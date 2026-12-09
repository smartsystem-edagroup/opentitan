// Copyright lowRISC contributors.
// Licensed under the Apache License, Version 2.0, see LICENSE for details.
// SPDX-License-Identifier: Apache-2.0
//
// Firmware OpenTitan per il trasferimento sicuro (AES-CTR) tra L2 e cluster PULP.
//
// Idea di fondo
//   * Attivazioni: il contatore CTR dipende SOLO dall'indirizzo L2 del byte:
//         blocco = (indirizzo_L2 - L2_ARENA_BASE) / 16
//     Chi scrive e chi legge lo stesso byte arrivano allo stesso blocco, qualunque
//     sia il loro tiling. IV e chiave sono casuali e cambiano a ogni nuovo tensore
//     (una tabella di "record" per intervallo di indirizzi, vedi sezione A).
//   * Pesi: IV e chiave vengono annunciati dal cluster (IV_MASK / INIT_MASK) e il
//     contatore e' relativo alla base del tensore (come nel firmware originale).
//   * Ogni segmento (una riga di un trasferimento 2D) e' un trasferimento a se':
//     si copia il dato in una finestra di blocchi interi in TCDM all'offset `head`,
//     si cifra/decifra la finestra, e si copia fuori solo il segmento utile.
//     I byte attorno al segmento sono spazzatura e vengono scartati (in CTR ogni
//     byte dipende solo dal suo keystream, non dai vicini).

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

// =====================================================================
// Configurazione
// =====================================================================

#define L2_ARENA_BASE          0x78000000u   // inizio della L2: origine del contatore delle attivazioni
#define CLUSTER_ADDR_LIMIT     0x50000000u   // sotto questo valore gli indirizzi sono relativi al cluster
#define MAILBOX_IRQ_ID         159
#define MAX_ACT_RECORDS        32            // tensori di attivazione cifrati vivi contemporaneamente

#define TITANSSL_IBL1_BASE     0xe0004000    // scratch per l'entropia, in SRAM OT
#define TITANSSL_TEST_WORDSIZES 18
#define ACT_RANDOM_WORDS       12            // 4 parole di IV + 8 parole di chiave

#define OT_DEBUG 0                           // 1 = stampe di debug
#define DBG(...) do { if (OT_DEBUG) printf(__VA_ARGS__); } while (0)

//comment this to disable cycle counters OT side
//#define OT_BENCHMARK

#define ENTROPY_CMD(m, i) ((bitfield_field32_t){.mask = m, .index = i})

typedef struct {
    uint8_t *data;
} titanssl_batch_t;

static titanssl_batch_t rng;                 // buffer dell'entropia (punta a TITANSSL_IBL1_BASE)

static uint32_t AesKey[8]   = {0};           // chiave dei pesi, ricevuta con INIT_MASK
static uint32_t kHmacKey[8] = {0};

static void fatal(const char *msg) {
  printf("[OT] FATAL: %s\r\n", msg);
  while (1) {
    asm volatile("wfi");
  }
}

static void rng_buffer_init(void) {
  rng.data = (uint8_t*) TITANSSL_IBL1_BASE;
  for (size_t i = 0; i < TITANSSL_TEST_WORDSIZES * 4; i++)
    rng.data[i] = 0x00;
}

// =====================================================================
// Motore AES (invariato rispetto al firmware originale)
// =====================================================================

uint32_t _aes_get_keyreg(uint32_t idx){
    uint32_t reg_offset[8*2] = {
        AES_KEY_SHARE0_0_REG_OFFSET, AES_KEY_SHARE0_1_REG_OFFSET,
        AES_KEY_SHARE0_2_REG_OFFSET, AES_KEY_SHARE0_3_REG_OFFSET,
        AES_KEY_SHARE0_4_REG_OFFSET, AES_KEY_SHARE0_5_REG_OFFSET,
        AES_KEY_SHARE0_6_REG_OFFSET, AES_KEY_SHARE0_7_REG_OFFSET,
        AES_KEY_SHARE1_0_REG_OFFSET, AES_KEY_SHARE1_1_REG_OFFSET,
        AES_KEY_SHARE1_2_REG_OFFSET, AES_KEY_SHARE1_3_REG_OFFSET,
        AES_KEY_SHARE1_4_REG_OFFSET, AES_KEY_SHARE1_5_REG_OFFSET,
        AES_KEY_SHARE1_6_REG_OFFSET, AES_KEY_SHARE1_7_REG_OFFSET
    };
    return reg_offset[idx];
}

uint32_t _aes_get_ivreg(uint32_t idx){
    uint32_t reg_offset[4] = {
        AES_IV_0_REG_OFFSET, AES_IV_1_REG_OFFSET,
        AES_IV_2_REG_OFFSET, AES_IV_3_REG_OFFSET
    };
    return reg_offset[idx];
}

uint32_t _aes_get_datainreg(uint32_t idx){
    uint32_t reg_offset[4] = {
        AES_DATA_IN_0_REG_OFFSET, AES_DATA_IN_1_REG_OFFSET,
        AES_DATA_IN_2_REG_OFFSET, AES_DATA_IN_3_REG_OFFSET
    };
    return reg_offset[idx];
}

// Configura il motore in CTR/256 bit con chiave e IV dati. Il contatore parte da `aes_iv`
// e avanza di 1 per ogni blocco elaborato.
void aes_init(uint32_t* aes_iv, uint32_t *aes_key) {

  mmio_region_t aes;
  uint32_t reg;

  utils_entropy_init();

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

  // Initialize key shares
  for (size_t i = 0; i < 8; i++) {
    mmio_region_write32(aes, _aes_get_keyreg(i), aes_key[i]);       // SHARE0 = key
    mmio_region_write32(aes, _aes_get_keyreg(i + 8), 0x00000000);   // SHARE1 = 0
  }

  reg = mmio_region_read32(aes, AES_CTRL_SHADOWED_REG_OFFSET);
  reg = bitfield_field32_read(reg, AES_CTRL_SHADOWED_MODE_FIELD);
  if (reg != AES_CTRL_SHADOWED_MODE_VALUE_AES_ECB) {
      while(!mmio_region_get_bit32(aes, AES_STATUS_REG_OFFSET, AES_STATUS_IDLE_BIT));
      for (size_t i = 0; i < 4; i++) {
          mmio_region_write32(aes, _aes_get_ivreg(i), aes_iv[i]);
      }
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
// SEZIONE A - Contesti di cifratura: chi fornisce IV, chiave e base del contatore
// =====================================================================

// Tutto cio' che serve per cifrare/decifrare un segmento:
//   contatore del byte all'indirizzo L2 `a` = iv + (a - base) / 16
typedef struct {
  uint32_t iv[4];
  uint32_t key[8];
  uint32_t base;       // indirizzo L2 che corrisponde al blocco 0
} crypto_ctx_t;

// --- Attivazioni: un record per tensore, indicizzato per intervallo di indirizzi L2 ---

typedef struct {
  bool     used;
  uint32_t transfer_id;   // il trasferimento che scrive questo tensore
  uint32_t lo, hi;        // intervallo L2 [lo, hi) scritto finora
  uint32_t iv[4];         // nonce di questo tensore (casuale)
  uint32_t key[8];        // chiave di questo tensore (casuale)
} act_record_t;

static act_record_t act_table[MAX_ACT_RECORDS];

static void act_table_clear(void) {
  memset(act_table, 0, sizeof(act_table));
}

static act_record_t *act_find_writer(uint32_t transfer_id) {
  for (int i = 0; i < MAX_ACT_RECORDS; i++)
    if (act_table[i].used && act_table[i].transfer_id == transfer_id)
      return &act_table[i];
  return NULL;
}

static act_record_t *act_find_containing(uint32_t addr) {
  for (int i = 0; i < MAX_ACT_RECORDS; i++)
    if (act_table[i].used && act_table[i].lo <= addr && addr < act_table[i].hi)
      return &act_table[i];
  return NULL;
}

// Un tensore nuovo: IV e chiave freschi dal CSRNG.
static act_record_t *act_new_record(uint32_t transfer_id) {
  act_record_t *r = NULL;
  for (int i = 0; i < MAX_ACT_RECORDS; i++)
    if (!act_table[i].used) { r = &act_table[i]; break; }
  if (r == NULL) fatal("tabella dei record di attivazione piena");

  utils_csrng_randgen(&rng, ACT_RANDOM_WORDS);
  const uint32_t *w = (const uint32_t *) rng.data;
  memcpy(r->iv,  w,     sizeof(r->iv));
  memcpy(r->key, w + 4, sizeof(r->key));

  r->used = true;
  r->transfer_id = transfer_id;
  r->lo = 0xFFFFFFFFu;
  r->hi = 0;
  return r;
}

// Un tensore che occupa degli indirizzi sostituisce chi li occupava prima (e' gia' morto).
static void act_evict_overlaps(const act_record_t *keep) {
  for (int i = 0; i < MAX_ACT_RECORDS; i++) {
    act_record_t *r = &act_table[i];
    if (r->used && r != keep && r->lo < keep->hi && keep->lo < r->hi)
      r->used = false;
  }
}

static void ctx_from_record(const act_record_t *r, crypto_ctx_t *ctx) {
  memcpy(ctx->iv,  r->iv,  sizeof(ctx->iv));
  memcpy(ctx->key, r->key, sizeof(ctx->key));
  ctx->base = L2_ARENA_BASE;
}

// Scrittura (cifratura) di [addr, addr+span): estende o crea il record del tensore.
static void act_ctx_for_write(uint32_t transfer_id, uint32_t addr, uint32_t span, crypto_ctx_t *ctx) {
  if (addr < L2_ARENA_BASE) fatal("cifratura verso un indirizzo fuori dall'arena L2");

  act_record_t *r = act_find_writer(transfer_id);
  if (r == NULL) r = act_new_record(transfer_id);

  if (addr < r->lo)        r->lo = addr;
  if (addr + span > r->hi) r->hi = addr + span;
  act_evict_overlaps(r);

  ctx_from_record(r, ctx);
}

// Lettura (decifratura) a partire da `addr`: trova il record che contiene l'indirizzo.
static bool act_ctx_for_read(uint32_t addr, crypto_ctx_t *ctx) {
  const act_record_t *r = act_find_containing(addr);
  if (r == NULL) return false;
  ctx_from_record(r, ctx);
  return true;
}

// --- Pesi: IV e chiave annunciati dal cluster, base = base del tensore ---

// Il primo tile di un tensore di pesi associa il suo transfer_id alla propria base
// (e' la base del tensore se il primo tile e' a offset 0, come nel firmware originale).
// IV e chiave vengono poi cercati nella hashmap, dove IV_MASK li ha registrati.
static bool weights_ctx(const memory_transfer_operation_altered_t *t, crypto_ctx_t *ctx) {
  static uint32_t unused_iv[4];
  uint32_t tensor_base;

  if (hashmap_get_random((uint32_t) t->transfer_id, &tensor_base, unused_iv, NULL) == HM_FALSE) {
    tensor_base = (uint32_t) t->src;
    hashmap_push_random((uint32_t) t->transfer_id, tensor_base, unused_iv, NULL);
  }

  uint32_t base;
  if (hashmap_get_random(tensor_base, &base, ctx->iv, ctx->key) == HM_FALSE)
    return false;

  ctx->base = base;
  return true;
}

// =====================================================================
// SEZIONE B - Un segmento: finestra di blocchi, AES in place, copia del solo segmento utile
// =====================================================================

// Il core OpenTitan vede la TCDM a passo 4 (difetto noto): la parola logica `i`,
// che il DMA scrive in modo lineare, e' all'indice i*4 della vista del core.
#define TCDM_WORD(i) (((volatile uint32_t *) TCDM_BASE)[(i) * 4])

static void dma_copy(uint32_t src, uint32_t dst, uint32_t size) {
  int id = idma_issue_1d(src, dst, size);
  wait_for_idma_eot(id);
}

// Cifra/decifra `nbytes` (multiplo di 16) a partire da TCDM_BASE, sul posto.
// Il motore e' gia' stato inizializzato: il contatore avanza da solo di 1 per blocco.
static void aes_ctr_in_place(uint32_t nbytes) {
  mmio_region_t aes = mmio_region_from_addr(TOP_EARLGREY_AES_BASE_ADDR);

  for (uint32_t w = 0; w < nbytes / 4; w += 4) {
    for (int j = 0; j < 4; j++)
      mmio_region_write32(aes, _aes_get_datainreg(j), TCDM_WORD(w + j));

    while (!mmio_region_get_bit32(aes, AES_STATUS_REG_OFFSET, AES_STATUS_OUTPUT_VALID_BIT));

    for (int j = 0; j < 4; j++) {
      TCDM_WORD(w + j) = mmio_region_read32(aes, AES_DATA_OUT_0_REG_OFFSET + j * 4);

      // Lettura di servizio ereditata dal firmware originale (tcdm[j + count]).
      // Non rimuovere finche' non verificato sul TCDM.
      volatile uint32_t sink = ((volatile uint32_t *) TCDM_BASE)[w + j];
      (void) sink;
    }
  }
}

// Trasferisce `size` byte da `src` a `dst` cifrandoli o decifrandoli.
// Uno dei due indirizzi sta in L2 (src se si decifra, dst se si cifra) e decide il contatore.
static void crypt_segment(crypto_ctx_t *ctx, uint32_t src, uint32_t dst, uint32_t size, bool decrypt) {
  uint32_t l2_addr = decrypt ? src : dst;
  uint32_t offset  = l2_addr - ctx->base;
  uint32_t head    = offset % 16;                    // posizione del primo byte dentro il blocco
  uint32_t block   = offset / 16;                    // blocco che contiene il primo byte
  uint32_t nbytes  = (head + size + 15) & ~15u;      // blocchi interi che toccano il segmento

  uint32_t iv[4];                                    // copia: l'IV del contesto non va modificato
  memcpy(iv, ctx->iv, sizeof(iv));
  if (block != 0)
    add_u128_leword_visual(iv, block);
  aes_init(iv, ctx->key);

  uint32_t window = (uint32_t) TCDM_BASE + head;     // il dato entra nella finestra a offset head
  dma_copy(src, window, size);                       // byte prima e dopo: spazzatura, e va bene
  aes_ctr_in_place(nbytes);
  dma_copy(window, dst, size);                       // fuori solo il segmento utile
}

// =====================================================================
// SEZIONE C - Trasferimenti
// =====================================================================

// Un trasferimento sicuro, 1D o 2D: ogni riga e' un segmento a se' (nessun buffering).
//   decifratura (L2 -> L1): la sorgente ha lo stride, la destinazione e' compatta
//   cifratura   (L1 -> L2): la sorgente e' compatta, la destinazione ha lo stride
static void secure_transfer(memory_transfer_operation_altered_t *t, bool decrypt, bool geometry) {
  uint32_t len      = geometry ? (uint32_t) t->size_1d     : (uint32_t) t->size;
  uint32_t reps     = geometry ? (uint32_t) t->repetitions : 1;
  uint32_t src_step = decrypt ? (uint32_t) t->src_stride : len;
  uint32_t dst_step = decrypt ? len : (uint32_t) t->dst_stride;

  crypto_ctx_t ctx;
  if (decrypt) {
    // Prima le attivazioni (record per intervallo), poi i pesi (hashmap).
    if (!act_ctx_for_read((uint32_t) t->src, &ctx) && !weights_ctx(t, &ctx))
      fatal("nessun contesto di decifratura per questo trasferimento");
  } else {
    uint32_t span = (reps - 1) * dst_step + len;
    act_ctx_for_write((uint32_t) t->transfer_id, (uint32_t) t->dst, span, &ctx);
  }

  for (uint32_t i = 0; i < reps; i++) {
    crypt_segment(&ctx,
                  (uint32_t) t->src + i * src_step,
                  (uint32_t) t->dst + i * dst_step,
                  len, decrypt);
  }
}

static void plain_transfer(const memory_transfer_operation_altered_t *t, bool geometry) {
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

static int run_test(const dif_hmac_t *hmac, const char *data, size_t len,
                    const uint8_t *key, uint32_t *expected_digest) {
  dif_hmac_digest_t digest;

  test_start(hmac, key);
  hmac_testutils_push_message(hmac, data, len);
  hmac_testutils_fifo_empty_polled(hmac);
  hmac_testutils_check_message_length(hmac, len * 8);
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

static void handle_init(const memory_transfer_operation_altered_t *t, uint32_t flags) {
  if (flags & CLEAR_MASK)
    return;

  rng_buffer_init();
  act_table_clear();

  // t->src: chiave AES dei pesi, t->dst: chiave HMAC
  for (int i = 0; i < 8; i++) {
    AesKey[i]   = ((uint32_t *) t->src)[i];
    kHmacKey[i] = ((uint32_t *) t->dst)[i];
  }
}

static void handle_hmac(const memory_transfer_operation_altered_t *t) {
  dif_hmac_t hmac;
  test_setup(mmio_region_from_addr(TOP_EARLGREY_HMAC_BASE_ADDR), &hmac);

  // t->src = indirizzo dei pesi, t->dst = digest atteso, t->size = lunghezza dei pesi
  if (run_test(&hmac, (const char *) t->src, t->size, (uint8_t *) kHmacKey, (uint32_t *) t->dst) < 0)
    printf("[OT] HMAC check failed! Stopping network execution...");
}

// Il cluster annuncia IV e chiave di un tensore di pesi: t->src = base del tensore,
// t->dst = puntatore alle 4 parole dell'IV.
static void handle_iv(const memory_transfer_operation_altered_t *t) {
  static uint32_t iv[4];   // statico: la hashmap potrebbe tenere il puntatore
  for (int i = 0; i < 4; i++)
    iv[i] = ((uint32_t *) t->dst)[i];
  hashmap_push_random((uint32_t) t->src, (uint32_t) t->src, iv, AesKey);
}

static void handle_transfer(memory_transfer_operation_altered_t *t, uint32_t flags) {
  // Indirizzi relativi al cluster -> indirizzi globali
  if (t->src < CLUSTER_ADDR_LIMIT) {
    t->src += CLUSTER_SPM_BASE_ADDR;
  } else if (t->dst < CLUSTER_ADDR_LIMIT) {
    t->dst += CLUSTER_ADDR_LIMIT;
  }

  bool geometry = flags & GEOMETRY_MASK;

  if (flags & SECURE_MASK)
    secure_transfer(t, flags & OPERATION_MASK, geometry);
  else
    plain_transfer(t, geometry);
}

// Gestisce un messaggio. Ritorna true se bisogna avvisare il cluster a fine operazione.
static bool handle_message(uint32_t letter0, uint32_t letter1) {
  memory_transfer_operation_altered_t *t = (memory_transfer_operation_altered_t *) letter0;

#if OT_DEBUG
  debug_print_transfer(letter0, letter1);
#endif

  if (letter1 & HOST_MASK) {
    // Richiesta da CVA6: avvia il cluster. letter0 = indirizzo di boot.
    asm volatile("":::"memory");
    *(volatile uint32_t*)(0x7800FF00) = 0xFFFFFFF0;
    asm volatile("":::"memory");
    pulp_cluster_kick_off((void *) letter0);
    return false;
  }

  if (letter1 & END_MASK) {
    // Il cluster ha finito: letter0 == 0 se la rete e' andata a buon fine.
    mailbox_send(7, letter0, letter1);
    mb_write(0x1, MBOX_CAR_INT_SND_SET(7));
    hashmap_init();
    act_table_clear();
    return false;
  }

  if (letter1 & INIT_MASK) { handle_init(t, letter1); return true; }
  if (letter1 & HMAC_MASK) { handle_hmac(t);          return true; }
  if (letter1 & IV_MASK)   { handle_iv(t);            return true; }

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

  uint32_t iid = *PLIC_CLAIM_COMPLETE;
  if (iid == 0)
    return;

  if (iid == MAILBOX_IRQ_ID) {
    mb_write(0x1, MBOX_CAR_INT_RCV_CLR(1));
    mb_write(0x1, MBOX_CAR_INT_SND_CLR(1));

    uint32_t letter0 = 0x0;   // indirizzo della struct del trasferimento
    uint32_t letter1 = 0x0;   // tipo di trasferimento (flag)
    mailbox_read(1, &letter0, &letter1);

    bool notify = handle_message(letter0, letter1);

#ifdef OT_BENCHMARK
    printf("[OT BENCHMARKING] letter1 = %x, cycles = %d\r\n", letter1, (ibex_mcycle_read() - start_cycles));
#endif

    if (notify)
      notify_cluster();
  }

  *PLIC_CLAIM_COMPLETE = iid;
}

int main(int argc, char **argv) {

  //WARNING: rom/silicon_creator/uart.h has been modified to support astral architecture
  astral_uart_init(50000000, 115200);

  hashmap_init();
  act_table_clear();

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

  rng_buffer_init();

  while (1) {
      asm volatile("fence rw,rw" ::: "memory");
      asm volatile("wfi" ::: "memory");
      asm volatile("fence rw,rw" ::: "memory");
  }

  return 0;
}