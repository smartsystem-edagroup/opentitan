// Copyright lowRISC contributors.
// Licensed under the Apache License, Version 2.0, see LICENSE for details.
// SPDX-License-Identifier: Apache-2.0
//
// Firmware OpenTitan per il trasferimento sicuro (AES-CTR) tra L2 e cluster PULP.
//
// Idea di fondo
//   * Attivazioni: UNA sola chiave e UN solo IV per tutte, generati una volta all'avvio di
//     OpenTitan (non durante la rete). Il contatore CTR dipende solo dall'indirizzo L2:
//         blocco = (indirizzo_L2 - L2_ARENA_BASE) / 16
//     Chi scrive e chi legge lo stesso byte arrivano allo stesso blocco, qualunque sia il
//     loro tiling. Niente tabelle, niente transfer_id, niente accordi tra produttore e consumatore.
//   * Pesi: IV e chiave vengono annunciati dal cluster (IV_MASK / INIT_MASK) e il contatore e'
//     relativo alla base del tensore (come nel firmware originale).
//   * Ogni segmento (una riga di un trasferimento 2D) e' un trasferimento a se': si copia il dato
//     in una finestra di blocchi interi in TCDM all'offset `head`, si cifra/decifra la finestra,
//     e si copia fuori solo il segmento utile. I byte attorno al segmento sono spazzatura e
//     vengono scartati (in CTR ogni byte dipende solo dal suo keystream, non dai vicini).
//
// Limite noto: con un solo IV e una sola chiave, lo stesso indirizzo L2 ha sempre lo stesso keystream,
// anche per tensori diversi e per inferenze diverse.

#include <stdint.h>
#include <stdbool.h>
#include <string.h>

#include "hw/top_earlgrey/sw/autogen/top_earlgrey.h"

#include "sw/device/lib/testing/test_framework/ottf_main.h"
#include "sw/device/lib/testing/test_framework/check.h"
#include "sw/device/lib/dif/dif_uart.h"

#include "sw/device/lib/dif/dif_hmac.h"
#include "sw/device/lib/testing/hmac_testutils.h"

#include "sw/device/silicon_creator/rom/uart.h"
#include "sw/device/silicon_creator/rom/string_lib.h"
#include "sw/device/lib/runtime/ibex.h"
#include "sw/device/lib/base/abs_mmio.h"

#include "sw/device/lib/arch/device.h"
#include "sw/device/lib/base/mmio.h"
#include "sw/device/lib/base/bitfield.h"
#include "sw/device/lib/base/memory.h"

#include "aes_regs.h"   // generato con regtool.py

#include "mbox.h"
#include "idma.h"
#include "cluster.h"
#include "utils.h"
#include "hashmap.h"

#include "edn_regs.h"
#include "csrng_regs.h"          // Generated
#include "entropy_src_regs.h"    // Generated
#include "rsa.h"

// =====================================================================
// Configurazione
// =====================================================================

#define L2_ARENA_BASE          0x78000000u   // inizio della L2: origine del contatore delle attivazioni
#define CLUSTER_ADDR_LIMIT     0x50000000u   // sotto questo valore gli indirizzi sono relativi al cluster
#define MAILBOX_IRQ_ID         159

#define TITANSSL_IBL1_BASE     0xe0004000    // scratch per l'entropia, in SRAM OT
#define TITANSSL_TEST_WORDSIZES 18
#define ACT_RANDOM_WORDS       12            // 4 parole di IV + 8 parole di chiave (una volta, all'avvio)

// 1 = tra due segmenti con la stessa chiave si riscrive solo l'IV (veloce, da verificare sul SoC
//     con aes_fast_iv_test.c); 0 = aes_init completo a ogni segmento (lento, sicuro).
#define AES_FAST_IV            1

// Solo con AES_FAST_IV = 1. 1 = se cambia la chiave (pesi <-> attivazioni, o pesi di un altro
//     tensore) il motore, gia' configurato, riceve solo chiave + IV (aes_init_lite) invece di un
//     aes_init completo; 0 = ogni cambio di chiave fa un aes_init completo. Utile per isolare
//     un problema sul SoC: se con 0 funziona e con 1 no, il colpevole e' aes_init_lite.
#define AES_LITE_INIT          1

// Budget della TCDM accessibile al DMA: 32 KiB logici (vista lineare del DMA).
// La vista del core Ibex ha uno stride di 4 per parola: vedi TCDM_WORD sotto.
#define TCDM_BUFFER_BYTES      (32u * 1024u)

// 0 = percorso sequenziale, invariato rispetto al firmware funzionante.
// 1 = pipeline: 3 buffer DMA-in da PIPE_CHUNK_BYTES KiB + 1 buffer AES-output da PIPE_CHUNK_BYTES KiB.
//     DMA-in(c+1) procede durante AES(c); il DMA-out(c) parte appena finisce AES.
//     Una sola inizializzazione di AES-CTR per segmento e una sola notifica EU.
#define PIPE_DMA               1
#define PIPE_CHUNK_BYTES       (4u * 1024u)

// 1 = misura i cicli (mcycle) per funzione e stampa un riepilogo alla fine della rete.
//     Ogni misura costa qualche decina di cicli: il riepilogo riporta l'overhead stimato.
#define OT_PROFILE             0

// 1 = firmware completo: AES-CTR, HMAC, hashmap dei pesi, chiave/IV delle attivazioni.
// 0 = OpenTitan fa solo da broker dati: ogni trasferimento (anche quelli marcati SECURE_MASK) e'
//     una semplice copia DMA, e INIT / HMAC / IV vengono solo riconosciuti (il cluster viene
//     avvisato come prima) senza toccare AES, HMAC, entropia o hashmap.
//     Servono dati in chiaro in memoria: pesi e tensori non devono essere stati cifrati a monte.
//     Si puo' passare da riga di comando: -DOT_SECURE_ENABLE=0
#ifndef OT_SECURE_ENABLE
#define OT_SECURE_ENABLE       1
#endif

#define OT_DEBUG 0                           // 1 = stampe di debug
#define DBG(...) do { if (OT_DEBUG) printf(__VA_ARGS__); } while (0)

//comment this to disable cycle counters OT side
//#define OT_BENCHMARK

#define ENTROPY_CMD(m, i) ((bitfield_field32_t){.mask = m, .index = i})

typedef struct {
    uint8_t *data;
} titanssl_batch_t;

static titanssl_batch_t rng;                 // buffer dell'entropia (punta a TITANSSL_IBL1_BASE)

static uint32_t AesKeyEnc[32]   = {0};           // chiavi cifrate, ricevuta con INIT_MASK
static uint32_t kHmacKeyEnc[32] = {0};
static uint32_t AesKey[8] = {0};                // chiavi decifrate
static uint32_t kHmacKey[8] = {0};

static const uint8_t TITANSSL_TEST_MODULUS[TITANSSL_SIZE_KEY] = {
    0x69, 0xef, 0x70, 0x5d, 0xcd, 0xf5, 0x15, 0xb5, 0x6b, 0xa2, 0xcd, 0x2b,
    0x76, 0x3c, 0x6e, 0xdc, 0x13, 0x7,  0x6a, 0x9,  0x80, 0xe2, 0x2a, 0x24,
    0xc2, 0xb0, 0x32, 0x36, 0x67, 0x1b, 0x1d, 0xf2, 0xaa, 0xf9, 0xd4, 0xeb,
    0xc6, 0xf0, 0x3c, 0xe5, 0x94, 0x85, 0xd9, 0xc8, 0xa4, 0x79, 0x35, 0x77,
    0x38, 0x10, 0x1,  0x74, 0xc3, 0xd7, 0x6b, 0x10, 0xc2, 0xc1, 0x5d, 0xa0,
    0x57, 0x11, 0xd8, 0xc7, 0xd9, 0xdf, 0x78, 0xc5, 0xc3, 0x9,  0x84, 0x4d,
    0x28, 0x6c, 0xea, 0x55, 0x87, 0x35, 0x44, 0x85, 0xde, 0x70, 0xa8, 0xec,
    0x60, 0x3b, 0x7c, 0x5,  0x12, 0xb5, 0xb3, 0xbd, 0x75, 0x4,  0x40, 0x2b,
    0x6a, 0x35, 0x4,  0x21, 0x73, 0x5,  0x94, 0x8,  0x8,  0x2c, 0xe9, 0xb4,
    0x8c, 0xd,  0x7c, 0x76, 0xc5, 0x85, 0xa7, 0xa,  0xa1, 0x91, 0xe0, 0xad,
    0xae, 0xfa, 0xb,  0xc5, 0xc4, 0x88, 0x7e, 0xbe
};

static const uint8_t TITANSSL_TEST_PRIVATE[TITANSSL_SIZE_KEY] = {
    0x1,  0x66, 0x7f, 0x2,  0xdb, 0x27, 0x92, 0x7d, 0xd6, 0x41, 0x4e, 0xbf,
    0x47, 0x31, 0x95, 0x8e, 0xfb, 0x5d, 0xee, 0xa1, 0xdf, 0x6d, 0x31, 0xd2,
    0xeb, 0xee, 0xe2, 0xf4, 0xa4, 0x21, 0xa9, 0xb9, 0xd2, 0xcf, 0x94, 0xfe,
    0x13, 0x74, 0xc8, 0xc8, 0xc1, 0x38, 0x6f, 0xb0, 0x84, 0x9c, 0x57, 0x1,
    0x58, 0x91, 0xd6, 0x4,  0x4b, 0x9d, 0x49, 0x3,  0x6,  0x2e, 0x5c, 0xb1,
    0xe2, 0xb7, 0x66, 0x0,  0xf7, 0xad, 0xbb, 0xce, 0xc,  0x46, 0xa5, 0xeb,
    0xd9, 0x32, 0xc2, 0xf8, 0xca, 0xe7, 0xf1, 0xae, 0x8,  0x77, 0xce, 0xc4,
    0xa0, 0xa0, 0xdc, 0xef, 0x6d, 0x4c, 0xd7, 0xf0, 0x7a, 0x66, 0xf3, 0x2f,
    0xd5, 0x54, 0xde, 0xa8, 0xe5, 0xfb, 0xa9, 0xa2, 0x36, 0x21, 0xae, 0xff,
    0xd,  0xfa, 0xba, 0x6b, 0xfd, 0xa3, 0x6a, 0x84, 0xa4, 0x8b, 0x95, 0xd6,
    0xac, 0x5d, 0x4e, 0x2e, 0x7b, 0x14, 0x1f, 0x3d
};

static void fatal(const char *msg) {
  printf("[OT] FATAL: %s\r\n", msg);
  while (1) {
    asm volatile("wfi");
  }
}

volatile uint32_t* aes_regs =  (uint32_t *) 0xC1100054;
volatile uint32_t* aes_regs_out =  (uint32_t *) 0xC1100064;
volatile uint32_t* tcdm = (uint32_t *) 0xfff00000;

static void rng_buffer_init(void) {
  rng.data = (uint8_t*) TITANSSL_IBL1_BASE;
  for (size_t i = 0; i < TITANSSL_TEST_WORDSIZES * 4; i++)
    rng.data[i] = 0x00;
}

// =====================================================================
// SEZIONE P - Profilo dei cicli OT (mcycle), per funzione
// =====================================================================
//
// Ogni funzione misurata ha un contatore globale. Si attribuisce il tempo con una pila di frame:
//   self = cicli spesi nella funzione stessa (escluse le funzioni misurate che chiama)
//   incl = cicli dall'ingresso all'uscita (comprese le funzioni che chiama)
// Il tempo in cui non c'e' nessun frame attivo (main, wfi) va in PROF_OUTSIDE.
// Con OT_PROFILE = 0 tutte le macro spariscono e non resta nessun costo.

#if OT_PROFILE

static bool prof_report_pending = false;   // il riepilogo si stampa a fine handler, non dentro

typedef enum {
  PROF_OUTSIDE = 0,     // nessuna funzione misurata attiva (main, idle)
  PROF_IRQ,             // irq handler, totale
  PROF_MAILBOX,         // clear degli interrupt + lettura della mailbox
  PROF_MSG_HOST,        // avvio del cluster
  PROF_MSG_END,         // fine rete
  PROF_MSG_INIT,        // INIT_MASK
  PROF_MSG_HMAC,        // HMAC dei pesi
  PROF_MSG_IV,          // annuncio IV dei pesi
  PROF_PLAIN,           // trasferimento non sicuro
  PROF_SECURE,          // trasferimento sicuro (intero, tutte le righe)
  PROF_WEIGHTS_CTX,     // hashmap per i pesi
  PROF_CRYPT_SEGMENT,   // un segmento (una riga)
  PROF_ADD_IV,          // add_u128_leword_visual
  PROF_AES_START,       // aes_start (scelta tra init completo, lite e solo IV)
  PROF_AES_INIT,        // aes_init completo
  PROF_AES_INIT_LITE,   // solo chiave + IV, motore gia' configurato
  PROF_ENTROPY_INIT,    // utils_entropy_init, dentro aes_init
  PROF_AES_SET_IV,      // solo riscrittura IV
  PROF_DMA_IN,          // DMA dentro la finestra
  PROF_DMA_OUT,         // DMA fuori dalla finestra
  PROF_DMA_ISSUE,       // idma_issue_1d
  PROF_DMA_WAIT,        // wait_for_idma_eot
  PROF_AES_LOOP,        // ciclo AES sui blocchi
  PROF_AES_WAIT,        // attesa di OUTPUT_VALID, dentro il ciclo AES
  PROF_NOTIFY,          // doorbell all'Event Unit del cluster
  PROF_CALIB,           // solo per misurare l'overhead
  PROF_COUNT
} prof_id_t;

static const char *const prof_names[PROF_COUNT] = {
  "fuori (main / idle)",
  "irq handler (totale)",
  "mailbox read/clear",
  "msg: avvio cluster",
  "msg: fine rete",
  "msg: INIT",
  "msg: HMAC",
  "msg: IV pesi",
  "plain_transfer",
  "secure_transfer",
  "weights_ctx (hashmap)",
  "crypt_segment (1 riga)",
  "add_u128 (contatore)",
  "aes_start",
  "aes_init completo",
  "aes_init_lite (chiave + IV)",
  "utils_entropy_init",
  "aes_set_iv",
  "dma dentro la finestra",
  "dma fuori dalla finestra",
  "idma_issue_1d",
  "wait_for_idma_eot",
  "ciclo AES (blocchi)",
  "attesa OUTPUT_VALID",
  "notify cluster",
  "calibrazione",
};

#define PROF_MAX_DEPTH 24

typedef struct { prof_id_t id; uint32_t t_enter; } prof_frame_t;

static prof_frame_t prof_stack[PROF_MAX_DEPTH];
static int          prof_sp = 0;
static uint32_t     prof_last = 0;
static uint64_t     prof_self[PROF_COUNT], prof_incl[PROF_COUNT], prof_calls[PROF_COUNT];
static uint32_t     prof_pair_cycles = 0;     // costo misurato di una coppia enter/exit

static inline uint32_t prof_now(void) { return (uint32_t) ibex_mcycle_read(); }

// Attribuisce i cicli passati dall'ultimo evento alla funzione in cima alla pila.
static inline void prof_attribute(uint32_t now) {
  uint32_t delta = now - prof_last;       // corretto anche con un giro del contatore a 32 bit
  prof_last = now;
  prof_id_t who = (prof_sp > 0) ? prof_stack[prof_sp - 1].id : PROF_OUTSIDE;
  prof_self[who] += delta;
}

static inline void prof_enter(prof_id_t id) {
  uint32_t now = prof_now();
  prof_attribute(now);
  if (prof_sp < PROF_MAX_DEPTH) {
    prof_stack[prof_sp].id = id;
    prof_stack[prof_sp].t_enter = now;
    prof_sp++;
  }
}

static inline void prof_exit(prof_id_t id) {
  (void) id;
  uint32_t now = prof_now();
  prof_attribute(now);
  if (prof_sp > 0) {
    prof_sp--;
    prof_incl[prof_stack[prof_sp].id] += now - prof_stack[prof_sp].t_enter;
    prof_calls[prof_stack[prof_sp].id]++;
  }
}

// Azzera i contatori. I frame ancora aperti ripartono da adesso.
static void prof_reset(void) {
  uint32_t now = prof_now();
  memset(prof_self,  0, sizeof(prof_self));
  memset(prof_incl,  0, sizeof(prof_incl));
  memset(prof_calls, 0, sizeof(prof_calls));
  for (int i = 0; i < prof_sp; i++) prof_stack[i].t_enter = now;
  prof_last = now;
}

// Misura quanto costa una coppia enter/exit, poi azzera.
static void prof_init(void) {
  prof_sp = 0;
  prof_last = prof_now();
  uint32_t t0 = prof_now();
  for (int i = 0; i < 256; i++) {
    prof_enter(PROF_CALIB);
    prof_exit(PROF_CALIB);
  }
  uint32_t t1 = prof_now();
  prof_pair_cycles = (t1 - t0) >> 8;
  prof_reset();
}

// ---- aritmetica a 64 bit senza libgcc (niente moltiplicazioni/divisioni a 64 bit) ----

static uint32_t prof_div(uint64_t n, uint32_t d) {      // quoziente, saturato a 32 bit
  if (d == 0) return 0;
  uint64_t q = 0, r = 0;
  for (int i = 63; i >= 0; i--) {
    r = (r << 1) | ((n >> i) & 1u);
    if (r >= d) { r -= d; q |= (uint64_t) 1 << i; }
  }
  return q > 0xFFFFFFFFull ? 0xFFFFFFFFu : (uint32_t) q;
}

static uint64_t prof_mul1000(uint64_t x) { return (x << 10) - (x << 4) - (x << 3); }

// percentuale con un decimale, in decimi (123 = 12.3)
static uint32_t prof_pct10(uint64_t part, uint64_t whole) {
  if (whole == 0) return 0;
  while (whole > 0xFFFFFFFFull) { whole >>= 1; part >>= 1; }   // porta `whole` in 32 bit
  return prof_div(prof_mul1000(part), (uint32_t) whole);
}

static void prof_print_num(uint32_t v, int width) {
  int digits = 1;
  for (uint32_t t = v; t >= 10; t /= 10) digits++;
  for (int i = digits; i < width; i++) printf(" ");
  printf("%d", (int) v);
}

static void prof_print_pct(uint32_t pct10, int width) {
  uint32_t whole = pct10 / 10;
  int digits = 1;
  for (uint32_t t = whole; t >= 10; t /= 10) digits++;
  for (int i = digits + 2; i < width; i++) printf(" ");
  printf("%d.%d", (int) whole, (int) (pct10 % 10));
}

// Stampa il nome e lo riempie di spazi fino a `width`, per allineare le colonne.
static void prof_print_name(const char *name, int width) {
  printf("%s", name);
  int n = 0;
  while (name[n] != '\0') n++;           // lunghezza a mano: strlen non e' disponibile
  for (int i = n; i < width; i++) printf(" ");
}

// Stampa il riepilogo, ordinato per tempo proprio decrescente. Percentuali sul totale dei cicli contati.
static void prof_report(void) {
  prof_attribute(prof_now());

  uint64_t total = 0, in_functions = 0, pairs = 0;
  for (int i = 0; i < PROF_COUNT; i++) {
    if (i == PROF_CALIB) continue;
    total += prof_self[i];
    if (i != PROF_OUTSIDE) { in_functions += prof_self[i]; pairs += prof_calls[i]; }
  }
  uint64_t overhead = (uint64_t) prof_pair_cycles * pairs;

  printf("\r\n[PROF] ===== profilo dei cicli di OpenTitan (da INIT a fine rete) =====\r\n");
  printf("[PROF] cicli contati: %d kc | dentro le funzioni: %d kc (", (int) prof_div(total, 1000), (int) prof_div(in_functions, 1000));
  prof_print_pct(prof_pct10(in_functions, total), 0);
  printf(" pct)\r\n");
  printf("[PROF] overhead stimato del profilatore: %d cicli per misura, %d misure, circa %d kc (", (int) prof_pair_cycles,
         (int) pairs, (int) prof_div(overhead, 1000));
  prof_print_pct(prof_pct10(overhead, total), 0);
  printf(" pct del totale)\r\n");
  printf("[PROF] self = cicli nella funzione stessa; incl = comprese le funzioni che chiama; kc = migliaia di cicli\r\n\r\n");

  printf("[PROF] ");
  prof_print_name("funzione", 26);
  printf("  chiamate  self_kc  self_pct   incl_kc  incl_pct  cicli/chiamata\r\n");

  // ordine per self decrescente
  int order[PROF_COUNT], n = 0;
  for (int i = 0; i < PROF_COUNT; i++)
    if (i != PROF_CALIB && (prof_calls[i] > 0 || prof_self[i] > 0)) order[n++] = i;
  for (int a = 0; a < n; a++)
    for (int b = a + 1; b < n; b++)
      if (prof_self[order[b]] > prof_self[order[a]]) { int t = order[a]; order[a] = order[b]; order[b] = t; }

  for (int k = 0; k < n; k++) {
    int i = order[k];
    printf("[PROF] ");
    prof_print_name(prof_names[i], 26);
    printf("  ");
    prof_print_num((uint32_t) prof_calls[i], 8);
    printf("  ");
    prof_print_num(prof_div(prof_self[i], 1000), 7);
    printf("  ");
    prof_print_pct(prof_pct10(prof_self[i], total), 8);
    printf("  ");
    if (i == PROF_OUTSIDE) {
      printf("        -         -               -");
    } else {
      prof_print_num(prof_div(prof_incl[i], 1000), 8);
      printf("  ");
      prof_print_pct(prof_pct10(prof_incl[i], total), 8);
      printf("  ");
      prof_print_num(prof_div(prof_incl[i], (uint32_t) (prof_calls[i] ? prof_calls[i] : 1)), 14);
    }
    printf("\r\n");
  }
  printf("[PROF] ================================================================\r\n");
}

#define PROF_INIT()                prof_init()
#define PROF_RESET()               prof_reset()
#define PROF_BEGIN(id)             prof_enter(id)
#define PROF_END(id)               prof_exit(id)
#define PROF_CALL(id, ...)         do { prof_enter(id); __VA_ARGS__; prof_exit(id); } while (0)
#define PROF_REQUEST_REPORT()      do { prof_report_pending = true; } while (0)
#define PROF_REPORT_IF_PENDING()   do { if (prof_report_pending) { prof_report(); prof_reset(); prof_report_pending = false; } } while (0)

#else   // OT_PROFILE == 0: nessun costo

#define PROF_INIT()                do {} while (0)
#define PROF_RESET()               do {} while (0)
#define PROF_BEGIN(id)             do {} while (0)
#define PROF_END(id)               do {} while (0)
#define PROF_CALL(id, ...)         do { __VA_ARGS__; } while (0)
#define PROF_REQUEST_REPORT()      do {} while (0)
#define PROF_REPORT_IF_PENDING()   do {} while (0)

#endif

// =====================================================================
// SEZIONE R - Accesso diretto ai registri AES
// =====================================================================

// mmio_region_write32/read32 e le tabelle _aes_get_*reg() costano una chiamata (e per le tabelle
// anche la costruzione di un array sullo stack) a ogni accesso. Qui i registri sono raggiunti con
// un normale accesso volatile a TOP_EARLGREY_AES_BASE_ADDR + offset, con l'offset dato per nome:
// il compilatore lo riduce a una load/store con immediato.
//
// Il test su PC definisce prima AES_REG_WR / AES_REG_RD per collegare un modello software del
// motore; sul SoC valgono queste definizioni.
#ifndef AES_REG_WR
#define AES_REG_PTR(offset)       ((volatile uint32_t *)((uintptr_t) TOP_EARLGREY_AES_BASE_ADDR + (uintptr_t) (offset)))
#define AES_REG_WR(offset, value) (*AES_REG_PTR(offset) = (uint32_t) (value))
#define AES_REG_RD(offset)        (*AES_REG_PTR(offset))
#endif

// Lettura diretta di STATUS e attese attive su un suo bit.
#define AES_STATUS_BIT_SET(bit)   ((AES_REG_RD(AES_STATUS_REG_OFFSET) & (UINT32_C(1) << (bit))) != 0)
#define AES_WAIT_IDLE()           do { while (!AES_STATUS_BIT_SET(AES_STATUS_IDLE_BIT)) {} } while (0)
#define AES_WAIT_OUTPUT_VALID()   do { while (!AES_STATUS_BIT_SET(AES_STATUS_OUTPUT_VALID_BIT)) {} } while (0)

// Chiave a 256 bit: share0 = chiave, share1 = 0 (nessun mascheramento). `key` punta a 8 parole.
#define AES_WRITE_KEY(key) do {                                              \
    AES_REG_WR(AES_KEY_SHARE0_0_REG_OFFSET, (key)[0]);                       \
    AES_REG_WR(AES_KEY_SHARE0_1_REG_OFFSET, (key)[1]);                       \
    AES_REG_WR(AES_KEY_SHARE0_2_REG_OFFSET, (key)[2]);                       \
    AES_REG_WR(AES_KEY_SHARE0_3_REG_OFFSET, (key)[3]);                       \
    AES_REG_WR(AES_KEY_SHARE0_4_REG_OFFSET, (key)[4]);                       \
    AES_REG_WR(AES_KEY_SHARE0_5_REG_OFFSET, (key)[5]);                       \
    AES_REG_WR(AES_KEY_SHARE0_6_REG_OFFSET, (key)[6]);                       \
    AES_REG_WR(AES_KEY_SHARE0_7_REG_OFFSET, (key)[7]);                       \
    AES_REG_WR(AES_KEY_SHARE1_0_REG_OFFSET, 0);                              \
    AES_REG_WR(AES_KEY_SHARE1_1_REG_OFFSET, 0);                              \
    AES_REG_WR(AES_KEY_SHARE1_2_REG_OFFSET, 0);                              \
    AES_REG_WR(AES_KEY_SHARE1_3_REG_OFFSET, 0);                              \
    AES_REG_WR(AES_KEY_SHARE1_4_REG_OFFSET, 0);                              \
    AES_REG_WR(AES_KEY_SHARE1_5_REG_OFFSET, 0);                              \
    AES_REG_WR(AES_KEY_SHARE1_6_REG_OFFSET, 0);                              \
    AES_REG_WR(AES_KEY_SHARE1_7_REG_OFFSET, 0);                              \
  } while (0)

// Contatore iniziale (128 bit): `iv` punta a 4 parole.
#define AES_WRITE_IV(iv) do {                                                \
    AES_REG_WR(AES_IV_0_REG_OFFSET, (iv)[0]);                                \
    AES_REG_WR(AES_IV_1_REG_OFFSET, (iv)[1]);                                \
    AES_REG_WR(AES_IV_2_REG_OFFSET, (iv)[2]);                                \
    AES_REG_WR(AES_IV_3_REG_OFFSET, (iv)[3]);                                \
  } while (0)

// =====================================================================
// SEZIONE M - Motore AES: configurazione completa
// =====================================================================

// Configura il motore in CTR/256 bit con chiave e IV dati. Il contatore parte da `aes_iv`
// e avanza di 1 per ogni blocco elaborato.
void aes_init(uint32_t* aes_iv, uint32_t *aes_key) {

  mmio_region_t aes;
  uint32_t reg;

  PROF_CALL(PROF_ENTROPY_INIT, utils_entropy_init());

  aes = mmio_region_from_addr(TOP_EARLGREY_AES_BASE_ADDR);

  // Reset the IP
  while(!mmio_region_get_bit32(aes, AES_STATUS_REG_OFFSET, AES_STATUS_IDLE_BIT));
  reg = bitfield_bit32_write(0, AES_CTRL_SHADOWED_MANUAL_OPERATION_BIT, true);
  mmio_region_write32(aes, AES_CTRL_SHADOWED_REG_OFFSET, reg);
  mmio_region_write32(aes, AES_CTRL_SHADOWED_REG_OFFSET, reg);
  reg = bitfield_bit32_write(0, AES_TRIGGER_KEY_IV_DATA_IN_CLEAR_BIT, true);
  reg = bitfield_bit32_write(reg, AES_TRIGGER_DATA_OUT_CLEAR_BIT, true);
  mmio_region_write32(aes, AES_TRIGGER_REG_OFFSET, reg);
  while (!mmio_region_get_bit32(aes, AES_STATUS_REG_OFFSET, AES_STATUS_IDLE_BIT));
  reg = bitfield_field32_write(0, AES_CTRL_SHADOWED_OPERATION_FIELD,
                               AES_CTRL_SHADOWED_OPERATION_MASK);
  reg = bitfield_field32_write(reg, AES_CTRL_SHADOWED_MODE_FIELD,
                               AES_CTRL_SHADOWED_MODE_VALUE_AES_NONE);
  reg = bitfield_field32_write(reg, AES_CTRL_SHADOWED_KEY_LEN_FIELD,
                               AES_CTRL_SHADOWED_KEY_LEN_MASK);
  mmio_region_write32(aes, AES_CTRL_SHADOWED_REG_OFFSET, reg);
  mmio_region_write32(aes, AES_CTRL_SHADOWED_REG_OFFSET, reg);

  // Initialize AES IP configurations
  while(!mmio_region_get_bit32(aes, AES_STATUS_REG_OFFSET, AES_STATUS_IDLE_BIT));
  reg = bitfield_field32_write(0, AES_CTRL_SHADOWED_OPERATION_FIELD,
                               AES_CTRL_SHADOWED_OPERATION_VALUE_AES_ENC);
  reg = bitfield_field32_write(reg, AES_CTRL_SHADOWED_MODE_FIELD,
                               AES_CTRL_SHADOWED_MODE_VALUE_AES_CTR);
  reg = bitfield_field32_write(reg, AES_CTRL_SHADOWED_KEY_LEN_FIELD,
                               AES_CTRL_SHADOWED_KEY_LEN_VALUE_AES_256);
  reg = bitfield_field32_write(reg, AES_CTRL_SHADOWED_PRNG_RESEED_RATE_FIELD,
                               AES_CTRL_SHADOWED_PRNG_RESEED_RATE_VALUE_PER_64);
  reg = bitfield_bit32_write(reg, AES_CTRL_SHADOWED_MANUAL_OPERATION_BIT, false);
  reg = bitfield_bit32_write(reg, AES_CTRL_SHADOWED_SIDELOAD_BIT, false);
  mmio_region_write32(aes, AES_CTRL_SHADOWED_REG_OFFSET, reg);
  mmio_region_write32(aes, AES_CTRL_SHADOWED_REG_OFFSET, reg);

  // Initialize AES IP auxiliary configurations
  reg = bitfield_bit32_write(0, AES_CTRL_AUX_SHADOWED_KEY_TOUCH_FORCES_RESEED_BIT, false);
  reg = bitfield_bit32_write(reg, AES_CTRL_AUX_SHADOWED_FORCE_MASKS_BIT, false);
  mmio_region_write32(aes, AES_CTRL_AUX_SHADOWED_REG_OFFSET, reg);
  mmio_region_write32(aes, AES_CTRL_AUX_SHADOWED_REG_OFFSET, reg);
  mmio_region_write32(aes, AES_CTRL_AUX_REGWEN_REG_OFFSET, true);

  // Initialize key shares (SHARE0 = key, SHARE1 = 0)
  AES_WRITE_KEY(aes_key);

  reg = mmio_region_read32(aes, AES_CTRL_SHADOWED_REG_OFFSET);
  reg = bitfield_field32_read(reg, AES_CTRL_SHADOWED_MODE_FIELD);
  if (reg != AES_CTRL_SHADOWED_MODE_VALUE_AES_ECB) {
      AES_WAIT_IDLE();
      AES_WRITE_IV(aes_iv);
  }
}

// =====================================================================
// CSRNG (invariato rispetto al firmware originale)
// =====================================================================

void utils_csrng_randgen(titanssl_batch_t *dat, uint32_t words) {

  mmio_region_t entropy_src, csrng, edn0, edn1;
  uint32_t reg, len;
  bool ready;

  static const bitfield_field32_t kAppCmdFieldFlag0 = ENTROPY_CMD(0xf, 8);
  static const bitfield_field32_t kAppCmdFieldCmdId = ENTROPY_CMD(0xf, 0);
  static const bitfield_field32_t kAppCmdFieldCmdLen = ENTROPY_CMD(0xf, 4);
  static const bitfield_field32_t kAppCmdFieldGlen = ENTROPY_CMD(0x7ffff, 12);

  entropy_src = mmio_region_from_addr(TOP_EARLGREY_ENTROPY_SRC_BASE_ADDR);
  csrng = mmio_region_from_addr(TOP_EARLGREY_CSRNG_BASE_ADDR);
  edn0 = mmio_region_from_addr(TOP_EARLGREY_EDN0_BASE_ADDR);
  edn1 = mmio_region_from_addr(TOP_EARLGREY_EDN1_BASE_ADDR);

  // reset edn0
  reg = mmio_region_read32(edn0, EDN_CTRL_REG_OFFSET);
  reg = bitfield_field32_write(reg, EDN_CTRL_CMD_FIFO_RST_FIELD, kMultiBitBool4True);
  mmio_region_write32(edn0, EDN_CTRL_REG_OFFSET, reg);
  mmio_region_write32(edn0, EDN_CTRL_REG_OFFSET, EDN_CTRL_REG_RESVAL);

  // reset edn1
  reg = mmio_region_read32(edn1, EDN_CTRL_REG_OFFSET);
  reg = bitfield_field32_write(reg, EDN_CTRL_CMD_FIFO_RST_FIELD, kMultiBitBool4True);
  mmio_region_write32(edn1, EDN_CTRL_REG_OFFSET, reg);
  mmio_region_write32(edn1, EDN_CTRL_REG_OFFSET, EDN_CTRL_REG_RESVAL);

  // reset csrng
  mmio_region_write32(csrng, CSRNG_CTRL_REG_OFFSET, CSRNG_CTRL_REG_RESVAL);

  // reset entropy
  mmio_region_write32(entropy_src, ENTROPY_SRC_MODULE_ENABLE_REG_OFFSET,
                      ENTROPY_SRC_MODULE_ENABLE_REG_RESVAL);
  mmio_region_write32(entropy_src, ENTROPY_SRC_ENTROPY_CONTROL_REG_OFFSET,
                      ENTROPY_SRC_ENTROPY_CONTROL_REG_RESVAL);
  mmio_region_write32(entropy_src, ENTROPY_SRC_CONF_REG_OFFSET,
                      ENTROPY_SRC_CONF_REG_RESVAL);
  mmio_region_write32(entropy_src, ENTROPY_SRC_HEALTH_TEST_WINDOWS_REG_OFFSET,
                      ENTROPY_SRC_HEALTH_TEST_WINDOWS_REG_RESVAL);
  mmio_region_write32(entropy_src, ENTROPY_SRC_ALERT_THRESHOLD_REG_OFFSET,
                      ENTROPY_SRC_ALERT_THRESHOLD_REG_RESVAL);

  // entropy configure
  reg = bitfield_field32_write(0, ENTROPY_SRC_ENTROPY_CONTROL_ES_ROUTE_FIELD, kMultiBitBool4False);
  reg = bitfield_field32_write(reg, ENTROPY_SRC_ENTROPY_CONTROL_ES_TYPE_FIELD, kMultiBitBool4False);
  mmio_region_write32(entropy_src, ENTROPY_SRC_ENTROPY_CONTROL_REG_OFFSET, reg);
  reg = bitfield_field32_write(0, ENTROPY_SRC_CONF_FIPS_ENABLE_FIELD, kMultiBitBool4True);
  reg = bitfield_field32_write(reg, ENTROPY_SRC_CONF_ENTROPY_DATA_REG_ENABLE_FIELD, kMultiBitBool4False);
  reg = bitfield_field32_write(reg, ENTROPY_SRC_CONF_THRESHOLD_SCOPE_FIELD, kMultiBitBool4True);
  reg = bitfield_field32_write(reg, ENTROPY_SRC_CONF_RNG_BIT_ENABLE_FIELD, kMultiBitBool4False);
  reg = bitfield_field32_write(reg, ENTROPY_SRC_CONF_RNG_BIT_SEL_FIELD, 4);
  reg = bitfield_field32_write(reg, ENTROPY_SRC_CONF_ENTROPY_DATA_REG_ENABLE_FIELD, kMultiBitBool4False);
  mmio_region_write32(entropy_src, ENTROPY_SRC_CONF_REG_OFFSET, reg);
  reg = bitfield_field32_write(ENTROPY_SRC_HEALTH_TEST_WINDOWS_REG_RESVAL,
                               ENTROPY_SRC_HEALTH_TEST_WINDOWS_FIPS_WINDOW_FIELD, 0x0200);
  mmio_region_write32(entropy_src, ENTROPY_SRC_HEALTH_TEST_WINDOWS_REG_OFFSET, reg);

  reg = bitfield_field32_write(0, ENTROPY_SRC_ALERT_THRESHOLD_ALERT_THRESHOLD_FIELD, 2);
  reg = bitfield_field32_write(2, ENTROPY_SRC_ALERT_THRESHOLD_ALERT_THRESHOLD_INV_FIELD, 0xFFFD);
  mmio_region_write32(entropy_src, ENTROPY_SRC_ALERT_THRESHOLD_REG_OFFSET, reg);
  mmio_region_write32(entropy_src, ENTROPY_SRC_MODULE_ENABLE_REG_OFFSET, kMultiBitBool4True);

  // configure csrng
  reg = bitfield_field32_write(0, CSRNG_CTRL_ENABLE_FIELD, kMultiBitBool4True);
  reg = bitfield_field32_write(reg, CSRNG_CTRL_SW_APP_ENABLE_FIELD, kMultiBitBool4True);
  reg = bitfield_field32_write(reg, CSRNG_CTRL_READ_INT_STATE_FIELD, kMultiBitBool4True);
  mmio_region_write32(csrng, CSRNG_CTRL_REG_OFFSET, reg);

  // entropy reseed
  ready = false;
  do {
    reg = abs_mmio_read32(TOP_EARLGREY_CSRNG_BASE_ADDR + CSRNG_SW_CMD_STS_REG_OFFSET);
    ready = bitfield_bit32_read(reg, CSRNG_SW_CMD_STS_CMD_RDY_BIT);
  } while (!ready);

  reg = bitfield_field32_write(0, kAppCmdFieldCmdId, 2);
  reg = bitfield_field32_write(reg, kAppCmdFieldCmdLen, 0);
  reg = bitfield_field32_write(reg, kAppCmdFieldGlen, 0);
  abs_mmio_write32(TOP_EARLGREY_CSRNG_BASE_ADDR + CSRNG_CMD_REQ_REG_OFFSET, reg);

  // csrng generate
  ready = false;
  do {
    reg = mmio_region_read32(csrng, CSRNG_SW_CMD_STS_REG_OFFSET);
    ready = bitfield_bit32_read(reg, CSRNG_SW_CMD_STS_CMD_RDY_BIT);
  } while (!ready);

  len = (words + 3) / 4;

  reg = bitfield_field32_write(0, kAppCmdFieldCmdId, 3);
  reg = bitfield_field32_write(reg, kAppCmdFieldCmdLen, 0);
  reg = bitfield_field32_write(reg, kAppCmdFieldFlag0, kMultiBitBool4False);
  reg = bitfield_field32_write(reg, kAppCmdFieldGlen, len);
  mmio_region_write32(csrng, CSRNG_CMD_REQ_REG_OFFSET, reg);

  do {
    reg = mmio_region_read32(csrng, CSRNG_GENBITS_VLD_REG_OFFSET);
    ready = bitfield_bit32_read(reg, CSRNG_GENBITS_VLD_GENBITS_VLD_BIT);
  } while (!ready);

  for (size_t i = 0; i < words; ++i) {
    if (i % 4 == 0) {
      do {
        reg = mmio_region_read32(csrng, CSRNG_GENBITS_VLD_REG_OFFSET);
        ready = bitfield_bit32_read(reg, CSRNG_GENBITS_VLD_GENBITS_VLD_BIT);
      } while (!ready);
    }
    ((uint32_t*)dat->data)[i] = mmio_region_read32(csrng, CSRNG_GENBITS_REG_OFFSET);
  }
}

// =====================================================================
// SEZIONE A0 - Cache del motore AES: init completo solo la prima volta, poi lite o solo IV
// =====================================================================

// aes_init() e' costosa (entropia, reset, configurazione, chiave, IV). Una volta configurato il
// motore: tra due segmenti con la stessa chiave basta riscrivere i 4 registri dell'IV a motore
// idle (il contatore riparte da li'); con una chiave diversa bastano chiave + IV (aes_init_lite).
static bool     aes_ready = false;      // il motore e' configurato con aes_cached_key
static uint32_t aes_cached_key[8];

// Da chiamare quando qualcosa puo' aver toccato il motore (INIT, fine rete); all'avvio vale gia' false:
// il prossimo segmento fara' un aes_init completo.
static void aes_invalidate(void) {
  aes_ready = false;
}

// Riposiziona solo il contatore. Il motore deve essere idle ed essere gia' configurato
// con la chiave giusta.
static void aes_set_iv(const uint32_t *iv) {
  AES_WAIT_IDLE();
  AES_WRITE_IV(iv);
}

// Cambia chiave e contatore su un motore gia' configurato (CTR, 256 bit, cifratura, nessun
// mascheramento): niente entropia, reset o riscrittura di CTRL, solo share0 = chiave,
// share1 = 0, e poi l'IV. Ammesso solo se aes_ready, cioe' se un aes_init completo e' gia' stato
// fatto dopo l'ultimo aes_invalidate().
static void aes_init_lite(const uint32_t *iv, const uint32_t *key) {
  AES_WAIT_IDLE();
  AES_WRITE_KEY(key);
  AES_WAIT_IDLE();               // la scrittura della chiave rende il motore non idle per un po'
  AES_WRITE_IV(iv);
}

// Prepara il motore con chiave e contatore iniziale `iv`:
//   motore non configurato (avvio, dopo INIT o fine rete)        -> aes_init completo
//   chiave diversa dall'ultima                                    -> aes_init_lite
//   stessa chiave                                                 -> solo l'IV (aes_set_iv)
static void aes_start(uint32_t *iv, uint32_t *key) {
#if AES_FAST_IV
  if (aes_ready) {
    if (memcmp(aes_cached_key, key, sizeof(aes_cached_key)) == 0) {
      PROF_CALL(PROF_AES_SET_IV, aes_set_iv(iv));
      return;
    }
#if AES_LITE_INIT
    PROF_CALL(PROF_AES_INIT_LITE, aes_init_lite(iv, key));
    memcpy(aes_cached_key, key, sizeof(aes_cached_key));
    return;
#endif
  }
#endif
  PROF_CALL(PROF_AES_INIT, aes_init(iv, key));   // motore da configurare (o AES_FAST_IV = 0)
  memcpy(aes_cached_key, key, sizeof(aes_cached_key));
  aes_ready = true;
}

// =====================================================================
// SEZIONE A - Contesti di cifratura: chi fornisce IV, chiave e base del contatore
// =====================================================================

// Tutto cio' che serve per cifrare/decifrare un segmento:
//   contatore del byte all'indirizzo L2 `a` = iv + (a - base) / 16
typedef struct {
  uint32_t iv[4];
  uint32_t key[8];
  uint32_t base;       // indirizzo L2 che corrisponde al blocco 0
} crypto_ctx_t;

// --- Attivazioni: una sola chiave e un solo IV, base = inizio dell'arena L2 ---

static crypto_ctx_t act_ctx;

// `words`: 4 parole di IV seguite da 8 parole di chiave (casuali, generate una volta all'avvio).
static void act_ctx_init(const uint32_t *words) {
  memcpy(act_ctx.iv,  words,     sizeof(act_ctx.iv));
  memcpy(act_ctx.key, words + 4, sizeof(act_ctx.key));
  act_ctx.base = L2_ARENA_BASE;
}

// --- Pesi: IV e chiave annunciati dal cluster, base = base del tensore ---

// Se `t` e' un tensore di pesi (noto alla hashmap), riempie il contesto e ritorna true.
// Altrimenti ritorna false senza toccare niente, e il trasferimento e' un'attivazione.
static bool weights_ctx(const memory_transfer_operation_altered_t *t, crypto_ctx_t *ctx) {
  static uint32_t unused_iv[4];
  uint32_t tensor_base;

  // uint32_t base;
  if (hashmap_get_random(t->transfer_id,&(ctx->base), ctx->iv, ctx->key) == HM_FALSE)
    return false;

  return true;
}

// =====================================================================
// SEZIONE B - Un segmento: finestra di blocchi, AES in place, copia del solo segmento utile
// =====================================================================

// Il core OpenTitan vede la TCDM a passo 4 (difetto noto): la parola logica `i`,
// che il DMA scrive in modo lineare, e' all'indice i*4 della vista del core.
#define TCDM_WORD(i) (((volatile uint32_t *) TCDM_BASE)[(i) * 4])

static void dma_copy(uint32_t src, uint32_t dst, uint32_t size) {
  int id;
  PROF_BEGIN(PROF_DMA_ISSUE);
  id = idma_issue_1d(src, dst, size);
  PROF_END(PROF_DMA_ISSUE);
  PROF_BEGIN(PROF_DMA_WAIT);
  wait_for_idma_eot(id);
  PROF_END(PROF_DMA_WAIT);
}

// Legge 16-byte block dall'input logico `wbase` (in WORD) della TCDM.
// In PIPE_DMA=1 scrive i risultati SOLO nell'output [TCDM_BASE, +4096).
// In PIPE_DMA=0, con wbase=0, il comportamento rimane quello funzionante.
static void aes_ctr_in_place(uint32_t wbase, uint32_t nbytes) {
  volatile uint32_t cur;

  for (uint32_t w = 0; w < nbytes / 4; w += 4) {
    aes_regs[0] = tcdm[(wbase + w)*4];
    aes_regs[1] = tcdm[(wbase + w+1)*4];
    aes_regs[2] = tcdm[(wbase + w+2)*4];
    aes_regs[3] = tcdm[(wbase + w+3)*4];

    PROF_BEGIN(PROF_AES_WAIT);
    while ((*(volatile uint32_t *)((uintptr_t)TOP_EARLGREY_AES_BASE_ADDR + AES_STATUS_REG_OFFSET)
                              & (UINT32_C(1) << AES_STATUS_OUTPUT_VALID_BIT)) == 0) {}
    PROF_END(PROF_AES_WAIT);

    // L'output deve stare SEMPRE nella prima finestra TCDM (wbase=0).
    // Non scrivere in wbase: i tre buffer di input restano indipendenti.
    tcdm[(w+0)*4] = aes_regs_out[0];
    tcdm[(w+1)*4] = aes_regs_out[1];
    tcdm[(w+2)*4] = aes_regs_out[2];
    tcdm[(w+3)*4] = aes_regs_out[3];

    // Magic reads dell'implementazione funzionante, ora dall'output AES.
    cur = tcdm[(w+0)*4];
    cur = tcdm[(w+1)*4];
    cur = tcdm[(w+2)*4];
    cur = tcdm[(w+3)*4];
  }
}




#if PIPE_DMA

// Layout TCDM (offset nella vista LINEARE del DMA):
//   +0x0000 .. +0x0FFF  AES OUTPUT  (4 KiB): sorgente di OGNI DMA-out
//   +0x1000 .. +0x1FFF  INPUT 0     (4 KiB): fetch C0, C3, C6, ...
//   +0x2000 .. +0x2FFF  INPUT 1     (4 KiB): fetch C1, C4, C7, ...
//   +0x3000 .. +0x3FFF  INPUT 2     (4 KiB): fetch C2, C5, C8, ...
// Il core Ibex accede alle word della TCDM con stride *4: wbase e' in WORD,
// mentre gli indirizzi del DMA sono byte-addressed.
//
// Scheduling per ciascun chunk c:
//   wait DMA-in(c)      <-- NON immediatamente dopo l'issue
//   wait DMA-out(c-1)   <-- prima che AES riscriva l'output condiviso
//   issue DMA-in(c+1)  <-- il DMA legge/scrive un buffer di input diverso
//   AES(c)             <-- legge input c, scrive SEMPRE in OUTPUT
//   issue DMA-out(c)   <-- SOLO da OUTPUT, wait differita al giro successivo
// Al termine, wait DMA-out dell'ultimo chunk prima del doorbell EU.
//
// I DMA-in e DMA-out possono essere in coda allo stesso iDMA. Si assume che
// idma_issue_1d supporti l'accodamento e wait_for_idma_eot(id) attenda
// il completamento dell'ID specificato (da verificare sul DMA del SoC).
#define PIPE_INPUT_BUFS         3u
#define PIPE_AES_OUTPUT_BYTES   PIPE_CHUNK_BYTES
#define PIPE_OUTPUT_DMA_BASE    ((uint32_t)TCDM_BASE)
#define PIPE_INPUT_DMA_BASE     (PIPE_OUTPUT_DMA_BASE + PIPE_AES_OUTPUT_BYTES)
#define PIPE_NO_DMA            (-1)

#if (PIPE_CHUNK_BYTES < 16u) || ((PIPE_CHUNK_BYTES % 16u) != 0u) || \
    (PIPE_CHUNK_BYTES > PIPE_AES_OUTPUT_BYTES) || \
    ((PIPE_AES_OUTPUT_BYTES + PIPE_INPUT_BUFS * PIPE_CHUNK_BYTES) > TCDM_BUFFER_BYTES)
#error "PIPE_DMA: output 4 KiB e 3 input devono stare nella TCDM"
#endif

typedef struct {
  uint32_t len;       // bytes AES nel chunk: multiplo di 16
  uint32_t data_off;  // offset byte del payload utile (src/dst)
  uint32_t buf_off;   // offset dei byte utili nella finestra AES
  uint32_t data_len;  // solo i byte utili da trasferire tramite DMA
} pipe_chunk_t;

static inline uint32_t pipe_min(uint32_t a, uint32_t b) {
  return a < b ? a : b;
}
static inline uint32_t pipe_max(uint32_t a, uint32_t b) {
  return a > b ? a : b;
}

// Il chunk e' delimitato in coordinate della finestra CTR [0, nbytes).
// Solo il primo chunk puo' avere buf_off != 0 (se L2 non e' allineata a 16).
static inline void pipe_chunk(uint32_t c, uint32_t head, uint32_t size,
                              uint32_t nbytes, pipe_chunk_t *k) {
  const uint32_t lo = c * PIPE_CHUNK_BYTES;
  const uint32_t hi = lo + pipe_min(PIPE_CHUNK_BYTES, nbytes - lo);
  const uint32_t begin = pipe_max(lo, head);
  const uint32_t end = pipe_min(hi, head + size);
  k->len = hi - lo;
  k->data_off = begin - head;
  k->buf_off = begin - lo;
  k->data_len = end - begin;
}

// L'issue NON fa la wait: puo' sovrapporsi all'elaborazione AES.
static inline int pipe_issue(uint32_t src, uint32_t dst, uint32_t size) {
  PROF_BEGIN(PROF_DMA_ISSUE);
  int id = idma_issue_1d(src, dst, size);
  PROF_END(PROF_DMA_ISSUE);
  if (id < 0) fatal("PIPE_DMA: idma_issue_1d ha fallito");
  return id;
}

static inline void pipe_wait(int id) {
  if (id == PIPE_NO_DMA) return;
  PROF_BEGIN(PROF_DMA_WAIT);
  wait_for_idma_eot(id);
  PROF_END(PROF_DMA_WAIT);
}

static void crypt_chunked(uint32_t src, uint32_t dst, uint32_t size,
                          uint32_t head, uint32_t nbytes,
                          uint32_t *iv, uint32_t *key) {
  const uint32_t nchunks = nbytes / PIPE_CHUNK_BYTES +
                            ((nbytes % PIPE_CHUNK_BYTES) != 0u);
  int out_id = PIPE_NO_DMA;
  pipe_chunk_t cur;
  pipe_chunk(0, head, size, nbytes, &cur);

  // T0: DMA-in(C0) nel buffer input 0 (+0x1000), non in output (+0x0000).
  PROF_BEGIN(PROF_DMA_IN);
  int in_id = pipe_issue(src + cur.data_off,
                         PIPE_INPUT_DMA_BASE + cur.buf_off,
                         cur.data_len);
  PROF_END(PROF_DMA_IN);

  // aes_start viene eseguito mentre DMA-in(C0) puo' essere in volo.
  PROF_CALL(PROF_AES_START, aes_start(iv, key));

  for (uint32_t c = 0; c < nchunks; ++c) {
    const uint32_t b = c % PIPE_INPUT_BUFS;
    pipe_chunk(c, head, size, nbytes, &cur);

    // Attesa dell'input esattamente prima del suo uso nell'AES.
    pipe_wait(in_id);
    in_id = PIPE_NO_DMA;

    // La finestra output e' unica: il DMA-out del precedente chunk deve
    // aver finito di leggerla prima che AES(c) la sovrascriva.
    // Attendiamo QUI prima di programmare il prefetch (ordine utile se
    // il motore DMA e' FIFO e condivide un singolo canale).
    pipe_wait(out_id);
    //out_id = PIPE_NO_DMA;

    // Prefetch: non blocca; il DMA puo' procedere DURANTE AES(c).
    if (c + 1u < nchunks) {
      const uint32_t nb = (c + 1u) % PIPE_INPUT_BUFS;
      pipe_chunk_t next;
      pipe_chunk(c + 1u, head, size, nbytes, &next);
      PROF_BEGIN(PROF_DMA_IN);
      in_id = pipe_issue(src + next.data_off,
                         PIPE_INPUT_DMA_BASE + nb * PIPE_CHUNK_BYTES + next.buf_off,
                         next.data_len);
      PROF_END(PROF_DMA_IN);
    }

    // Il core legge dal buffer DMA-in b (word-offset logico) e scrive SOLO
    // in TCDM_BASE (+0x0000), come richiesto dalla routine AES.
    PROF_CALL(PROF_AES_LOOP,
              aes_ctr_in_place((PIPE_AES_OUTPUT_BYTES + b * PIPE_CHUNK_BYTES) / 4u,
                               cur.len));

    // L'output elaborato e' sempre nell'area dedicata +0x0000, non nel
    // buffer di input b. cur.buf_off e' il corretto offset per l'eventuale
    // disallineamento del primo chunk.
    PROF_BEGIN(PROF_DMA_OUT);
    out_id = pipe_issue(PIPE_OUTPUT_DMA_BASE + cur.buf_off,
                        dst + cur.data_off,
                        cur.data_len);
    PROF_END(PROF_DMA_OUT);
    // Nessuna wait qui: il DMA-out resta in volo fino al giro seguente.
  }

  // Tutti i dati a destinazione prima dell'unica notifica EU al cluster.
  pipe_wait(out_id);
}

#endif  // PIPE_DMA

// Trasferisce `size` byte da `src` a `dst` cifrandoli o decifrandoli.
// Uno dei due indirizzi sta in L2 (src se si decifra, dst se si cifra) e decide il contatore.
static void crypt_segment(crypto_ctx_t *ctx, uint32_t src, uint32_t dst, uint32_t size, bool decrypt) {
  if (size == 0) return;
  uint32_t l2_addr = decrypt ? src : dst;
  uint32_t offset  = l2_addr - ctx->base;
  uint32_t head    = offset % 16;                    // posizione del primo byte dentro il blocco
  uint32_t block   = offset / 16;                    // blocco che contiene il primo byte
  if (size > UINT32_MAX - head - 15u)
    fatal("segmento troppo grande per la finestra CTR");
  uint32_t nbytes  = (head + size + 15u) & ~15u;     // blocchi interi che toccano il segmento

  uint32_t iv[4];                                    // copia: l'IV del contesto non va modificato
  memcpy(iv, ctx->iv, sizeof(iv));
  if (block != 0)
    PROF_CALL(PROF_ADD_IV, add_u128_leword_visual(iv, block));
#if PIPE_DMA
  crypt_chunked(src, dst, size, head, nbytes, iv, ctx->key);
#else
  if (nbytes > TCDM_BUFFER_BYTES)
    fatal("PIPE_DMA=0: il segmento supera la TCDM da 32 KiB");
  PROF_CALL(PROF_AES_START, aes_start(iv, ctx->key));
  uint32_t window = (uint32_t) TCDM_BASE + head;     // il dato entra nella finestra a offset head
  PROF_CALL(PROF_DMA_IN, dma_copy(src, window, size));   // byte prima e dopo: spazzatura, e va bene
  PROF_CALL(PROF_AES_LOOP, aes_ctr_in_place(0, nbytes));
  #if OT_DEBUG 
    if(decrypt){
      printf("Decrypted payload : ");
      for(int i = 0; i < size / 4; i++){
        printf("%d ",TCDM_WORD(i));
      }
      printf("\r\n");
    }
  #endif
  PROF_CALL(PROF_DMA_OUT, dma_copy(window, dst, size));  // fuori solo il segmento utile
#endif
}

// =====================================================================
// SEZIONE C - Trasferimenti
// =====================================================================

// Un trasferimento sicuro, 1D o 2D: ogni riga e' un segmento a se'.
//   decifratura (L2 -> L1): la sorgente ha lo stride, la destinazione e' compatta
//   cifratura   (L1 -> L2): la sorgente e' compatta, la destinazione ha lo stride
static void secure_transfer(memory_transfer_operation_altered_t *t, bool decrypt, bool geometry) {
  uint32_t len      = geometry ? (uint32_t) t->size_1d     : (uint32_t) t->size;
  uint32_t reps     = geometry ? (uint32_t) t->repetitions : 1;
  uint32_t src_step = decrypt ? (uint32_t) t->src_stride : len;
  uint32_t dst_step = decrypt ? len : (uint32_t) t->dst_stride;

  // Pesi (noti alla hashmap) oppure attivazioni (chiave unica). I pesi si decifrano soltanto.
  crypto_ctx_t ctx;
  bool is_weights = false;
  // Nel caso in cui si stia decifrando, controlla che il trasferimento sia di pesi 
  // Se lo è, riempi il crypto context, altrimenti vai avanti e tratta come attivazioni
  if (decrypt) {
    PROF_BEGIN(PROF_WEIGHTS_CTX);
    is_weights = weights_ctx(t, &ctx);
    PROF_END(PROF_WEIGHTS_CTX);
  }
  // Se si tratta di attivazioni, riempi il ctx locale con il ctxt globale dedicato alle attivazioni
  // Si considera un solo IV globale, calcolato partendo dall'inizio di L2
  if (!is_weights) {
    uint32_t l2_addr = decrypt ? (uint32_t) t->src : (uint32_t) t->dst;
    // if (l2_addr < L2_ARENA_BASE) fatal("trasferimento cifrato fuori dall'arena L2");
    ctx = act_ctx;
  }
  // Cifra/Decifra il payload, visto che le operazioni sono equivalenti 
  // Non c'è estensione o aggiustamento degli indirizzi grazie alle proprietà di AES_CTR
  // Per uniformità ogni trasferimento è trattato come un 2D, per poi ricardere in 1D se reps == 1
  for (uint32_t i = 0; i < reps; i++) {
    PROF_CALL(PROF_CRYPT_SEGMENT,
              crypt_segment(&ctx,
                            (uint32_t) t->src + i * src_step,
                            (uint32_t) t->dst + i * dst_step,
                            len, decrypt));
  }
}

static void plain_transfer(const memory_transfer_operation_altered_t *t, bool geometry) {
  // Come nel percorso sicuro (crypt_segment): un trasferimento vuoto non lancia nessun DMA.
  if (geometry ? (t->size_1d == 0 || t->repetitions == 0) : (t->size == 0))
    return;

  if (!geometry) {
    dma_copy((uint32_t) t->src, (uint32_t) t->dst, (uint32_t) t->size);
  } else if (t->repetitions == 1) {
    dma_copy((uint32_t) t->src, (uint32_t) t->dst, (uint32_t) t->size_1d);
  } else {
    issue_idma_2d_emulated_strided((uint32_t) t->src, (uint32_t) t->dst,
                                   (uint32_t) t->size_1d,
                                   (uint32_t) t->src_stride, (uint32_t) t->dst_stride,
                                   (uint32_t) t->repetitions);
  }
}

// =====================================================================
// SEZIONE D - Messaggi dal cluster / CVA6, interrupt, main
// =====================================================================

static const dif_hmac_transaction_t kHmacTransactionConfig = {
    .digest_endianness = kDifHmacEndiannessLittle,
    .message_endianness = kDifHmacEndiannessLittle,
};

static void test_setup(mmio_region_t base_addr, dif_hmac_t *hmac) {
  CHECK_DIF_OK(dif_hmac_init(base_addr, hmac));
}

// If `key` == NULL use SHA256 mode, otherwise use the provided key in HMAC mode.
static void test_start(const dif_hmac_t *hmac, const uint8_t *key) {
  if (key == NULL) {
    CHECK_DIF_OK(dif_hmac_mode_sha256_start(hmac, kHmacTransactionConfig));
  } else {
    CHECK_DIF_OK(dif_hmac_mode_hmac_start(hmac, key, kHmacTransactionConfig));
  }
}

static void run_hmac(const dif_hmac_t *hmac) {
  CHECK_DIF_OK(dif_hmac_process(hmac));
}

// Messaggio autenticato: IV (16 byte) || dati cifrati
static int run_test(const dif_hmac_t *hmac, const uint8_t *iv, const char *data, size_t len,
                    const uint8_t *key, uint32_t *expected_digest) {
  dif_hmac_digest_t digest;

  test_start(hmac, key);
  hmac_testutils_push_message(hmac, (const char *) iv, 16);
  hmac_testutils_push_message(hmac, data, len);
  hmac_testutils_fifo_empty_polled(hmac);
  hmac_testutils_check_message_length(hmac, (len + 16) * 8);
  run_hmac(hmac);

  // attende il risultato e lo salva in digest.digest
  hmac_testutils_finish_polled(hmac, &digest);
  int j = 0;
  for (int i = 7; i >= 0; i--) {
    if (swap_endianness((uint32_t) digest.digest[i]) != expected_digest[j++])
      return -1;
  }
  return 1;
}

static inline void writew(uint32_t val, uintptr_t addr)
{
	asm volatile("sw %0, 0(%1)"
		     :
		     : "r"(val), "r"((volatile uint32_t *)addr)
		     : "memory");
}

void pulp_cluster_kick_off(void* boot_addr){
    volatile uint32_t cluster_boot_reg_addr = 0x50200040;

    for (int i = 0; i < 8; i++) {
      writew((uint32_t) boot_addr, cluster_boot_reg_addr);
      cluster_boot_reg_addr += 0x4;
    }

    //pulp_cluster_start
    writew(1, INT_CLUSTER_BOOTEN_ADDR);
    writew(1, INT_CLUSTER_FETCHEN_ADDR);
}

#define RSA_WORDS_MAX 32   // 1024 bit


static void handle_init(const memory_transfer_operation_altered_t *t, uint32_t flags) {
  if (flags & CLEAR_MASK)
    return;

  PROF_RESET();                          // il profilo copre una rete: da INIT a fine
  rng_buffer_init();
  aes_invalidate();

  // t->src: chiave AES dei pesi, t->dst: chiave HMAC
  for (int i = 0; i < 32; i++) {
    AesKeyEnc[i]   = ((uint32_t *) t->src)[i];
    kHmacKeyEnc[i] = ((uint32_t *) t->dst)[i];
  }

  //Chiavi encrypted copiate, ora le decifriamo 

  uint32_t emAes[RSA_WORDS_MAX];
  uint32_t emHmac[RSA_WORDS_MAX];

  titanssl_rsa_modexp(AesKeyEnc,emAes,(uint32_t *)TITANSSL_TEST_MODULUS,(uint32_t *)TITANSSL_TEST_PRIVATE,RSA_DECRYPT,RSA_WORDS_MAX);
  titanssl_rsa_modexp(kHmacKeyEnc,emHmac,(uint32_t *)TITANSSL_TEST_MODULUS,(uint32_t *)TITANSSL_TEST_PRIVATE,RSA_DECRYPT,RSA_WORDS_MAX);

  rsa_oaep_sha256_decode(emAes,RSA_WORDS_MAX,(uint8_t *)AesKey,sizeof(AesKey));
  rsa_oaep_sha256_decode(emHmac,RSA_WORDS_MAX,(uint8_t *)kHmacKey,sizeof(kHmacKey));

  // for(int i = 0; i < 8; i++){
  //   printf("AES[%d] = %x, HMAC[%d] = %x \r\n",i,AesKey[i],i,kHmacKey[i]);
  // }


}


// Risultato della verifica, usato poi dal gestore di HOST_MASK
static bool     code_verified = false;
static uint32_t verified_base = 0;
static uint32_t verified_size = 0;

// SHA-256 di: code_addr (4 byte LE) || code_size (4 byte LE) || .text
static void code_sha256(uint32_t code_addr, uint32_t code_size, dif_hmac_digest_t *digest) {
    dif_hmac_t hmac;
    uint32_t header[2] = { code_addr, code_size };   // in memoria sono gia' LE

    test_setup(mmio_region_from_addr(TOP_EARLGREY_HMAC_BASE_ADDR), &hmac);
    test_start(&hmac, NULL);                           // NULL = modalita' SHA-256
    hmac_testutils_push_message(&hmac, (const char *) header, sizeof(header));
    hmac_testutils_push_message(&hmac, (const char *) code_addr, code_size);
    hmac_testutils_fifo_empty_polled(&hmac);
    hmac_testutils_check_message_length(&hmac, (uint64_t) (sizeof(header) + code_size) * 8);
    run_hmac(&hmac);
    hmac_testutils_finish_polled(&hmac, digest);
}

// Blocco EMSA-PKCS1-v1_5 atteso (1024 bit), nello stesso formato di out[]:
// parole da 32 bit, parola 0 = la meno significativa
static void pkcs1_expected(const dif_hmac_digest_t *digest, uint32_t em[RSA_WORDS_MAX]) {
    for (int i = 0; i < 8; i++)
        em[i] = digest->digest[i];    // hash
    em[8]  = 0x05000420;              // DigestInfo SHA-256: 30 31 30 0d 06 09 60 86 48 01 65 03 04 02 01 05 00 04 20
    em[9]  = 0x03040201;
    em[10] = 0x86480165;
    em[11] = 0x0d060960;
    em[12] = 0x00303130;              // byte 00 separatore + inizio DigestInfo
    for (int i = 13; i < 31; i++)
        em[i] = 0xFFFFFFFF;           // padding
    em[31] = 0x0001FFFF;              // 00 01 FF FF
}

// Richiesta da CVA6: letter0 = indirizzo di una code_sig_req_t
static void handle_signature(uint32_t letter0) {
    const volatile code_sig_req_t *req = (const volatile code_sig_req_t *) letter0;

    code_verified = false;            // una nuova richiesta annulla la verifica precedente

    // Campi della richiesta letti una sola volta
    uint32_t n_addr    = req->n_addr;
    uint32_t e_addr    = req->e_addr;
    uint32_t sig_addr  = req->sig_addr;
    uint32_t code_addr = req->code_addr;
    uint32_t code_size = req->code_size;
    uint32_t rsa_words = req->rsa_words;
    uint32_t pub_exp   = *(const volatile uint32_t *) e_addr;

    printf("[OT] Code sign request @ 0x%08x: code=0x%08x size=%u words=%u e=0x%08x\r\n",
           letter0, code_addr, code_size, rsa_words, pub_exp);

    // Controlli prima di usare i valori ricevuti
    if (rsa_words != RSA_WORDS_MAX || pub_exp != 65537 ||
        code_size == 0 || code_addr + code_size < code_addr) {
        printf("[OT] Code sign: parametri non supportati\r\n");
        return;
    }

    static uint32_t exp[RSA_WORDS_MAX];
    static uint32_t out[RSA_WORDS_MAX];
    static uint32_t em[RSA_WORDS_MAX];

    // e come numero LE da rsa_words parole
    for (uint32_t i = 0; i < rsa_words; i++)
        exp[i] = 0;
    exp[0] = pub_exp;

    // 1) out = sig^e mod n (modulo e firma copiati in DMEM direttamente dagli indirizzi ricevuti)
    titanssl_rsa_modexp((const uint32_t *) sig_addr, out,
                        (const uint32_t *) n_addr, exp, RSA_DECRYPT, rsa_words);

    // 2) hash del codice in memoria e blocco atteso
    dif_hmac_digest_t digest;
    code_sha256(code_addr, code_size, &digest);
    pkcs1_expected(&digest, em);

    // 3) confronto su tutte le parole, senza uscire al primo errore
    uint32_t diff = 0;
    for (uint32_t i = 0; i < rsa_words; i++)
        diff |= out[i] ^ em[i];

    if (diff != 0) {
        printf("[OT] Code sign: firma NON valida\r\n");
        printf("[OT]   out = "); for (int i = rsa_words - 1; i >= 0; i--) printf("%08x", out[i]); printf("\r\n");
        printf("[OT]   em  = "); for (int i = rsa_words - 1; i >= 0; i--) printf("%08x", em[i]);  printf("\r\n");
        return;
    }

    verified_base = code_addr;
    verified_size = code_size;
    code_verified = true;
    printf("[OT] Code sign: firma valida\r\n");
}

// L'HMAC copre IV || pesi cifrati. Il cluster manda prima il messaggio IV_MASK, quindi
// l'IV del tensore e' gia' nella hashmap (chiave: transfer_id = id del tensore).
static void handle_hmac(const memory_transfer_operation_altered_t *t) {
  dif_hmac_t hmac;
  test_setup(mmio_region_from_addr(TOP_EARLGREY_HMAC_BASE_ADDR), &hmac);

  uint32_t base, iv[4], key[8];
  if (hashmap_get_random(t->transfer_id, &base, iv, key) == HM_FALSE || base != (uint32_t) t->src) {
    printf("[OT] HMAC check failed: missing IV! Stopping network execution...");
    return;
  }

  // t->src = indirizzo dei pesi, t->dst = digest atteso, t->size = lunghezza dei pesi
  if (run_test(&hmac, (const uint8_t *) iv, (const char *) t->src, t->size, (uint8_t *) kHmacKey, (uint32_t *) t->dst) < 0)
    printf("[OT] HMAC check failed! Stopping network execution...");
}

// Il cluster annuncia IV e chiave di un tensore di pesi: t->src = base del tensore,
// t->dst = puntatore alle 4 parole dell'IV.
static void handle_iv(const memory_transfer_operation_altered_t *t) {
  static uint32_t iv[4];   // statico: la hashmap potrebbe tenere il puntatore
  for (int i = 0; i < 4; i++)
    iv[i] = ((uint32_t *) t->dst)[i];
  hashmap_push_random((uint32_t) t->transfer_id, (uint32_t) t->src, iv, AesKey);
}


static void handle_transfer(memory_transfer_operation_altered_t *t, uint32_t flags) {
  // Indirizzi relativi al cluster -> indirizzi globali
  // Probabilmente non è necessario
  if (t->src < CLUSTER_ADDR_LIMIT) {
    t->src += CLUSTER_SPM_BASE_ADDR;
  } else if (t->dst < CLUSTER_ADDR_LIMIT) {
    t->dst += CLUSTER_ADDR_LIMIT;
  }

  uint32_t dst =(uint32_t)t->dst;

  bool geometry = flags & GEOMETRY_MASK;

  if (OT_SECURE_ENABLE && (flags & SECURE_MASK)) {
    uint32_t op = flags & OPERATION_MASK;

    // Controllo solo per le operazioni che scrivono nella SPM del cluster
    // if (op && (dst < CLUSTER_SPM_BASE_ADDR || dst >= CLUSTER_SPM_END_ADDR)) {
    //   printf("[ OT ]Malicious Request!!! Ignoring....\r\n");
    //   mailbox_send(7, 1, 0);
    //   mb_write(0x1, MBOX_CAR_INT_SND_SET(7));
    // }

    PROF_CALL(PROF_SECURE, secure_transfer(t, op, geometry));
  }
  else
    PROF_CALL(PROF_PLAIN, plain_transfer(t, geometry));
}

// Gestisce un messaggio. Ritorna true se bisogna avvisare il cluster a fine operazione.
static bool handle_message(uint32_t letter0, uint32_t letter1) {
  memory_transfer_operation_altered_t *t = (memory_transfer_operation_altered_t *) letter0;
  

#if OT_DEBUG
  debug_print_transfer(letter0, letter1);
#endif

  if (letter1 & HOST_MASK) {
    // Richiesta da CVA6: avvia il cluster. letter0 = indirizzo di boot.
    PROF_BEGIN(PROF_MSG_HOST);
    asm volatile("":::"memory");
    *(volatile uint32_t*)(0x7800FF00) = 0xFFFFFFF0;
    asm volatile("":::"memory");
    pulp_cluster_kick_off((void *) letter0);
    PROF_END(PROF_MSG_HOST);
    return false;
  }

  if (letter1 & END_MASK) {
    // Il cluster ha finito: letter0 == 0 se la rete e' andata a buon fine.
    PROF_BEGIN(PROF_MSG_END);
    hashmap_init();
    aes_invalidate();
    PROF_END(PROF_MSG_END);
    PROF_REQUEST_REPORT(); 
    mailbox_send(7, letter0, letter1);
    mb_write(0x1, MBOX_CAR_INT_SND_SET(7));              // il riepilogo si stampa a fine handler
    return false;
  }

  // Modalita' broker: INIT / HMAC / IV non fanno nulla, ma il cluster va comunque avvisato
  // (aspetta il doorbell dopo ogni messaggio).
  if (!OT_SECURE_ENABLE && (letter1 & (INIT_MASK | HMAC_MASK | IV_MASK)))
    return true;
  if (letter1 & CODE_SIG_MASK) {handle_signature(letter0); return true;}
  if (letter1 & INIT_MASK) { PROF_CALL(PROF_MSG_INIT, handle_init(t, letter1)); return true; }
  if (letter1 & HMAC_MASK) { PROF_CALL(PROF_MSG_HMAC, handle_hmac(t));          return true; }
  if (letter1 & IV_MASK)   { PROF_CALL(PROF_MSG_IV,   handle_iv(t));            return true; }

  handle_transfer(t, letter1);
  return true;
}

static void notify_cluster(void) {
  uint32_t *eu_addr = (uint32_t *) eu_evt_trig_cluster_addr(IDMA_EVENT);   // doorbell dell'Event Unit
  *eu_addr = 0x1;                                                          // coreSet mask: core 0
}

void external_irq_handler(void) {
#ifdef OT_BENCHMARK
  uint32_t start_cycles = ibex_mcycle_read();
#endif
  PROF_BEGIN(PROF_IRQ);

  uint32_t iid = *PLIC_CLAIM_COMPLETE;
  if (iid == 0) {
    PROF_END(PROF_IRQ);
    return;
  }

  if (iid == MAILBOX_IRQ_ID) {
    uint32_t letter0 = 0x0;   // indirizzo della struct del trasferimento
    uint32_t letter1 = 0x0;   // tipo di trasferimento (flag)

    PROF_BEGIN(PROF_MAILBOX);
    mb_write(0x1, MBOX_CAR_INT_RCV_CLR(1));
    mb_write(0x1, MBOX_CAR_INT_SND_CLR(1));
    mailbox_read(1, &letter0, &letter1);
    PROF_END(PROF_MAILBOX);

    // Funzione bloccante che si occupa della gestione del messaggio
    // La funzione ritorna solo quando l'operazione è finita 
    // IDEA : Si potrebbe creare una variante che ritorna anticipatamente per creare trasferimenti e cifratura async
    bool notify = handle_message(letter0, letter1);

#ifdef OT_BENCHMARK
    printf("[OT BENCHMARKING] letter1 = %x, cycles = %d\r\n", letter1, (ibex_mcycle_read() - start_cycles));
#endif

    if (notify)
      PROF_CALL(PROF_NOTIFY, notify_cluster());
    #if OT_DEBUG
    printf("[OT]Cluster EU Rang!");
    #endif
  }

  *PLIC_CLAIM_COMPLETE = iid;
  PROF_END(PROF_IRQ);

  PROF_REPORT_IF_PENDING();             // dopo aver chiuso l'handler: la stampa non sporca la misura
}

int main(int argc, char **argv) {

  //WARNING: rom/silicon_creator/uart.h has been modified to support astral architecture
  astral_uart_init(50000000, 115200);

  hashmap_init();
  PROF_INIT();

  // PLIC e interrupt
  printf("OpenTitan: PLIC set UP...\r\n");

  unsigned val = 0xe0000001;
  asm volatile("csrw mtvec, %0\n" : : "r"(val));     // vettore degli interrupt in SRAM

  unsigned val_1 = 0x00001808;                       // global interrupt enable
  unsigned val_2 = 0x00000800;                       // external interrupts
  asm volatile("csrw  mstatus, %0\n" : : "r"(val_1));
  asm volatile("csrw  mie, %0\n"     : : "r"(val_2));

  int volatile *plic_prio = (int *) 0xC800027C;      // priority reg
  int volatile *plic_en   = (int *) 0xC8002010;      // enable reg
  *plic_prio = 1;                                    // priorita' dell'interrupt della mailbox
  *plic_en   = 0x80000000;                           // abilita l'interrupt

  // Chiave e IV delle attivazioni: una volta sola, all'avvio (la rete non ha ancora girato)
  // Genera ACT_RANDOM_WORDS = 12 word da 32 bit random, le funzioni sono rimodellate ma operano come quelle nel firmware hand-made
  if (OT_SECURE_ENABLE) {
    rng_buffer_init();
    utils_csrng_randgen(&rng, ACT_RANDOM_WORDS);
    // Inizializza il context di cifratura, contenente chiave e IV generati all'avvio di OpenTitan
    act_ctx_init((const uint32_t *) rng.data);
  } else {
    printf("OpenTitan: modalita' broker (OT_SECURE_ENABLE = 0), nessuna cifratura\r\n");
  }

  utils_entropy_init();

  while (1) {
      asm volatile("fence rw,rw" ::: "memory");
      asm volatile("wfi" ::: "memory");
      asm volatile("fence rw,rw" ::: "memory");
  }

  return 0;
}