/*
 * iDMA microbenchmark (OpenTitan / Ibex) - versione "leggibile"
 *
 * Come e' organizzato il file:
 *   1. definizioni: memorie, registri iDMA, pochi helper piccoli
 *   2. main(): una sezione per test, ognuna scritta per esteso dall'alto in basso
 *
 * Test:
 *   T0  sanity check (il lancio funziona, done_id avanza, i dati arrivano)
 *   T1  dimensione del trasferimento
 *   T2  memoria sorgente / memoria destinazione
 *   T3  numero di trasferimenti
 *   T4  granularita' (stesso volume, pezzi sempre piu' piccoli)
 *   T5  bloccante vs non bloccante (sovrapposizione DMA / calcolo)
 *   T6  trasferimenti back-to-back
 *   T7  notifica del completamento (polling stretto vs polling con pausa)
 *   T8  quanti lanci consecutivi accetta l'hardware (outstanding) + altri stream
 *   T9  nota sugli initiator
 *
 * Ogni test stampa righe "Tn chiave=valore". I tempi sono in cicli (ibex_mcycle_read).
 * Nessun printf dentro le parti cronometrate.
 */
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

#include "idma.h"


/* ==========================================================================
 * 1. DEFINIZIONI
 * ========================================================================== */

/* ---- Interruttori (mettili a 0/1 qui sotto, oppure da riga di comando con -D) ---- */
#ifndef USE_LIB_WAIT
#define USE_LIB_WAIT 0   /* 1 = aspetta con wait_for_idma_eot() della libreria (senza timeout) */
#endif
#ifndef TEST_2D
#define TEST_2D 0        /* 1 = prova anche il 2D hardware (dipende dal layout del registro conf) */
#endif
#ifndef TEST_L1
#define TEST_L1 1        /* 0 = salta la memoria L1 del cluster (se leggerla pianta il core) */
#endif
#ifndef TEST_TCDM
#define TEST_TCDM 1      /* 0 = salta la TCDM di OpenTitan */
#endif
#ifndef BENCH_SPIN_LIMIT
#define BENCH_SPIN_LIMIT 4000000u  /* letture di done_id prima di dichiarare timeout */
#endif
#ifndef BENCH_HALT
#define BENCH_HALT() do { asm volatile("wfi"); } while (0)
#endif

/* ---- Memorie (indirizzi visti dal DMA) ---- */
#define MEM_L2    0x78000000u
#define MEM_L3    0x80000000u
#define MEM_L1    0x50000000u   /* L1 del cluster */
#define MEM_TCDM  0xfff00000u   /* TCDM di OpenTitan */

/* In ogni memoria uso due regioni da 8 KB: dati sorgente all'inizio, destinazione 8 KB dopo. */
#define SRC_OFFSET  0x0000u
#define DST_OFFSET  0x2000u

/* Valore con cui riempio la destinazione prima di ogni prova: se dopo il
 * trasferimento trovo ancora questo valore, quella word non e' stata scritta. */
#define POISON  0xDEADBEEFu

/* Valore atteso della word numero w nei dati sorgente (e quindi anche nella destinazione) */
#define TEST_PATTERN(w)  (((w) * 2654435761u) ^ 0x5A5A5A5Au)

/* ---- Registri iDMA usati direttamente ---- */
#define IDMA_REG(offset)  (*(volatile uint32_t *)(uintptr_t)(IDMA_BASE + (offset)))
#define DMA_DONE_ID       IDMA_REG(IDMA_DONE_ID_BASE)   /* ultimo id completato (stream 0) */
#define DMA_STATUS        IDMA_REG(IDMA_STATUS_BASE)    /* stato dello stream 0 */
/* Attenzione: NON leggere mai IDMA_NEXT_ID(n) "per guardare": la lettura LANCIA un trasferimento. */

/* ---- Cicli ---- */
#define CYCLES()  ((uint32_t)ibex_mcycle_read())

/* ---- Contatori globali (li leggo e li azzero nei test) ---- */
static uint32_t g_errors  = 0;  /* word sbagliate, somma di tutti i test  */
static int      g_timeout = 0;  /* diventa 1 se un'attesa va in timeout   */
static uint32_t g_retries = 0;  /* rifiuti del lancio contati da dma_launch_retry() */


/* ---- Helper 1: dove la CPU deve leggere/scrivere una word ----
 * 'base' e' la memoria (MEM_L2, ...), 'offset' dove parte la regione (in byte,
 * come lo vede il DMA), 'w' il numero della word dentro la regione.
 * Tutte le memorie sono lineari tranne la TCDM di OpenTitan: la CPU la vede con
 * le word a 16 byte l'una dall'altra invece di 4 (e' il "tcdm[i*4]" del firmware). */
static volatile uint32_t *cpu_word(uint32_t base, uint32_t offset, uint32_t w)
{
  if (base == MEM_TCDM) {
    return (volatile uint32_t *)(uintptr_t)(base + (offset + 4u * w) * 4u);
  }
  return (volatile uint32_t *)(uintptr_t)(base + offset + 4u * w);
}

/* ---- Helper 2: scrive il pattern nei dati sorgente ---- */
static void fill_pattern(uint32_t base, uint32_t offset, uint32_t bytes)
{
  for (uint32_t w = 0; w < bytes / 4u; w++) {
    *cpu_word(base, offset, w) = TEST_PATTERN(w);
  }
}

/* ---- Helper 3: riempie la destinazione con POISON ---- */
static void fill_poison(uint32_t base, uint32_t offset, uint32_t bytes)
{
  for (uint32_t w = 0; w < bytes / 4u; w++) {
    *cpu_word(base, offset, w) = POISON;
  }
}

/* ---- Helper 4: conta le word della destinazione diverse dal pattern atteso ---- */
static uint32_t count_errors(uint32_t base, uint32_t offset, uint32_t bytes)
{
  uint32_t errors = 0;
  for (uint32_t w = 0; w < bytes / 4u; w++) {
    if (*cpu_word(base, offset, w) != TEST_PATTERN(w)) {
      errors++;
    }
  }
  return errors;
}

/* ---- Helper 5: aspetta la fine del trasferimento con id 'id' ----
 * Cicla FINCHE' done_id e' minore di id. Il cast a int32_t nella sottrazione fa
 * funzionare il confronto anche se il contatore a 32 bit va in wraparound.
 * Ritorna 0 se ok, -1 se e' scaduto il timeout (e mette g_timeout = 1). */
static int dma_wait(uint32_t id)
{
#if USE_LIB_WAIT
  wait_for_idma_eot((int)id);
  return 0;
#else
  uint32_t spins = 0;
  while ((int32_t)(DMA_DONE_ID - id) < 0) {
    spins++;
    if (spins >= BENCH_SPIN_LIMIT) {
      g_timeout = 1;
      return -1;
    }
  }
  return 0;
#endif
}

/* ---- Helper 6: lancia un trasferimento; se l'hardware lo rifiuta (id == 0) riprova ----
 * Ogni rifiuto incrementa g_retries. Ritorna l'id, oppure 0 se rifiuta ancora dopo
 * 100000 tentativi (quindi il problema non e' la coda piena). */
static uint32_t dma_launch_retry(uint32_t src, uint32_t dst, uint32_t bytes)
{
  uint32_t id = idma_issue_1d(src, dst, bytes);
  uint32_t tries = 0;
  while (id == 0 && tries < 100000u) {
    g_retries++;
    tries++;
    id = idma_issue_1d(src, dst, bytes);
  }
  return id;
}

/* ---- Helper 7: "lavoro" di calcolo finto, solo registri, nessun accesso a memoria ---- */
static void __attribute__((noinline)) busy_work(uint32_t iterations)
{
  uint32_t acc = 1;
  while (iterations--) {
    acc = acc * 1664525u + 1013904223u;
    asm volatile("" : "+r"(acc));   /* impedisce al compilatore di eliminare il ciclo */
  }
}


/* ==========================================================================
 * 2. MAIN
 * ========================================================================== */
int main(int argc, char **argv)
{
  (void)argc;
  (void)argv;

  astral_uart_init(50000000, 115200);  /* custom silicon_creator/rom/uart.h */

  printf("\r\n=== iDMA microbenchmark ===\r\n");
  printf("memorie: L2=0x%x L3=0x%x L1=0x%x TCDM_OT=0x%x\r\n", MEM_L2, MEM_L3, MEM_L1, MEM_TCDM);
  printf("cfg: usa_wait_libreria=%d test_2d=%d test_l1=%d test_tcdm=%d spin_limit=%d\r\n",
         USE_LIB_WAIT, TEST_2D, TEST_L1, TEST_TCDM, BENCH_SPIN_LIMIT);

  {
    uint32_t a = CYCLES();
    uint32_t b = CYCLES();
    printf("overhead del timer: %d cicli (e' incluso in ogni misura)\r\n", b - a);
  }


  /* ======================================================================
   * T0 - SANITY CHECK
   * Lancia un solo trasferimento da 4 KB (L2 -> L3) e controlla le ipotesi su
   * cui si basa tutto il resto: il lancio ritorna un id != 0, done_id arriva
   * a quell'id, i dati sono corretti. Se qualcosa non torna mi fermo.
   * ====================================================================== */
  {
    uint32_t src = MEM_L2 + SRC_OFFSET;
    uint32_t dst = MEM_L3 + DST_OFFSET;
    uint32_t bytes = 4096;

    printf("--- T0 sanity ---\r\n");
    printf("T0 done_id iniziale=%d status=0x%x\r\n", DMA_DONE_ID, DMA_STATUS);

    fill_pattern(MEM_L2, SRC_OFFSET, bytes);
    fill_poison(MEM_L3, DST_OFFSET, bytes);

    uint32_t id = idma_issue_1d(src, dst, bytes);
    uint32_t done_just_after = DMA_DONE_ID;          /* letto subito dopo il lancio */
    int wait_result = dma_wait(id);
    uint32_t done_at_end = DMA_DONE_ID;
    uint32_t errors = count_errors(MEM_L3, DST_OFFSET, bytes);
    g_errors += errors;

    printf("T0 id=%d done_subito_dopo=%d done_alla_fine=%d wait=%d errori=%d\r\n",
           id, done_just_after, done_at_end, wait_result, errors);

    if (id == 0 || wait_result != 0 || errors != 0 || (int32_t)(done_at_end - id) < 0) {
      printf("T0 FALLITO: lancio rifiutato (id=0), timeout, dati errati o done_id che non raggiunge id.\r\n");
      printf("T0 il benchmark non e' significativo, mi fermo.\r\n");
      goto fine;
    }
    if ((int32_t)(done_just_after - id) < 0) {
      printf("T0 OK (il trasferimento non era ancora finito quando il lancio e' tornato)\r\n");
    } else {
      printf("T0 OK (attenzione: il trasferimento era gia' finito quando il lancio e' tornato)\r\n");
    }
  }


  /* ======================================================================
   * T1 - DIMENSIONE DEL TRASFERIMENTO
   * Un trasferimento alla volta (lancio + attesa), L2 -> L3, dimensione
   * crescente. Per ogni dimensione: 1 prova di riscaldamento + 8 misurate.
   * Da leggere: 'min' = tempo minimo; con size piccola e' quasi solo l'overhead
   * fisso, con size grande domina la banda (bpc = byte per ciclo).
   * ====================================================================== */
  {
    uint32_t src = MEM_L2 + SRC_OFFSET;
    uint32_t dst = MEM_L3 + DST_OFFSET;
    uint32_t sizes[7] = { 4, 16, 64, 256, 1024, 4096, 8192 };
    uint32_t min_cycles[7];
    int reps = 8;

    printf("--- T1 dimensione (L2 -> L3, bloccante, %d ripetizioni) ---\r\n", reps);

    for (int k = 0; k < 7; k++) {
      uint32_t bytes = sizes[k];
      uint32_t min_total = 0xFFFFFFFFu;
      uint32_t min_launch = 0xFFFFFFFFu;
      uint32_t sum_total = 0;
      uint32_t errors = 0;

      fill_pattern(MEM_L2, SRC_OFFSET, bytes);

      for (int rep = 0; rep <= reps; rep++) {          /* rep 0 = riscaldamento, non conta */
        fill_poison(MEM_L3, DST_OFFSET, bytes);

        uint32_t t_start = CYCLES();
        uint32_t id = idma_issue_1d(src, dst, bytes);
        uint32_t t_launched = CYCLES();
        if (id == 0) {
          printf("T1 size=%d: lancio rifiutato, mi fermo\r\n", bytes);
          goto fine;
        }
        if (dma_wait(id) != 0) {
          printf("T1 size=%d: TIMEOUT, mi fermo\r\n", bytes);
          goto fine;
        }
        uint32_t t_done = CYCLES();

        errors += count_errors(MEM_L3, DST_OFFSET, bytes);
        if (rep == 0) {
          continue;
        }

        uint32_t total = t_done - t_start;
        uint32_t launch = t_launched - t_start;
        sum_total += total;
        if (total < min_total)   min_total = total;
        if (launch < min_launch) min_launch = launch;
      }

      g_errors += errors;
      min_cycles[k] = min_total;

      uint32_t bpc100 = (bytes * 100u) / min_total;    /* byte per ciclo x 100 */
      printf("T1 size=%d min=%d medio=%d lancio_min=%d bpc=%d.%d%d errori=%d\r\n",
             bytes, min_total, sum_total / reps, min_launch,
             bpc100 / 100, (bpc100 / 10) % 10, bpc100 % 10, errors);
    }

    /* Stima grossolana: il tempo a 4 byte e' (quasi) tutto overhead; la pendenza tra 4 B e 8 KB e' la banda. */
    if (min_cycles[6] > min_cycles[0]) {
      uint32_t extra_bytes = sizes[6] - sizes[0];
      uint32_t bw100 = (extra_bytes * 100u) / (min_cycles[6] - min_cycles[0]);
      printf("T1 stima: overhead fisso ~ %d cicli, banda asintotica ~ %d.%d%d byte/ciclo\r\n",
             min_cycles[0], bw100 / 100, (bw100 / 10) % 10, bw100 % 10);
    }
  }


  /* ======================================================================
   * T2 - MEMORIA SORGENTE / MEMORIA DESTINAZIONE
   * Tutte le coppie (sorgente, destinazione) tra le memorie abilitate, con
   * un trasferimento piccolo (64 B, misura la latenza) e uno grande (4096 B,
   * misura la banda). Stampo gli indirizzi base, non codici.
   * ====================================================================== */
  {
    uint32_t memories[4];
    int n_memories = 0;
    int reps = 4;

    memories[n_memories++] = MEM_L2;
    memories[n_memories++] = MEM_L3;
    if (TEST_L1)   memories[n_memories++] = MEM_L1;
    if (TEST_TCDM) memories[n_memories++] = MEM_TCDM;

    printf("--- T2 sorgente/destinazione (piccolo=64B, grande=4096B, %d ripetizioni) ---\r\n", reps);

    for (int s = 0; s < n_memories; s++) {
      for (int d = 0; d < n_memories; d++) {
        uint32_t src_mem = memories[s];
        uint32_t dst_mem = memories[d];
        uint32_t src = src_mem + SRC_OFFSET;
        uint32_t dst = dst_mem + DST_OFFSET;
        uint32_t min_small = 0xFFFFFFFFu;
        uint32_t min_large = 0xFFFFFFFFu;
        uint32_t errors = 0;
        int refused = 0;

        for (int size_index = 0; size_index < 2 && !refused; size_index++) {
          uint32_t bytes = (size_index == 0) ? 64u : 4096u;

          fill_pattern(src_mem, SRC_OFFSET, bytes);

          for (int rep = 0; rep <= reps; rep++) {       /* rep 0 = riscaldamento */
            fill_poison(dst_mem, DST_OFFSET, bytes);

            uint32_t t_start = CYCLES();
            uint32_t id = idma_issue_1d(src, dst, bytes);
            if (id == 0) {
              refused = 1;
              break;
            }
            if (dma_wait(id) != 0) {
              printf("T2 src=0x%x dst=0x%x TIMEOUT, mi fermo\r\n", src_mem, dst_mem);
              goto fine;
            }
            uint32_t total = CYCLES() - t_start;

            errors += count_errors(dst_mem, DST_OFFSET, bytes);
            if (rep == 0) {
              continue;
            }
            if (size_index == 0 && total < min_small) min_small = total;
            if (size_index == 1 && total < min_large) min_large = total;
          }
        }

        g_errors += errors;
        if (refused) {
          printf("T2 src=0x%x dst=0x%x lancio rifiutato (indirizzo non raggiungibile dal DMA?)\r\n", src_mem, dst_mem);
          continue;
        }

        uint32_t bpc100 = (4096u * 100u) / min_large;
        printf("T2 src=0x%x dst=0x%x piccolo=%d grande=%d bpc=%d.%d%d errori=%d\r\n",
               src_mem, dst_mem, min_small, min_large,
               bpc100 / 100, (bpc100 / 10) % 10, bpc100 % 10, errors);
      }
    }
  }


  /* ======================================================================
   * T3 - NUMERO DI TRASFERIMENTI
   * N trasferimenti da 256 B (L2 -> L3), N = 1, 2, 4, 8, 16, in due modi:
   *   seq   = lancio e attendo ogni trasferimento prima del successivo
   *   batch = lancio tutti di fila e attendo solo l'ultimo
   * Se l'hardware rifiuta un lancio (coda piena) il batch riprova: 'rifiuti'
   * conta i tentativi respinti, 'lancio_max' il lancio piu' lento.
   * Da leggere: batch_per (cicli per trasferimento) piu' basso di seq_per =
   * nessun tempo morto tra un trasferimento e l'altro.
   * ====================================================================== */
  {
    uint32_t counts[5] = { 1, 2, 4, 8, 16 };
    uint32_t chunk = 256;

    printf("--- T3 numero di trasferimenti (%d B ciascuno, L2 -> L3) ---\r\n", chunk);

    for (int k = 0; k < 5; k++) {
      uint32_t n = counts[k];
      uint32_t total_bytes = n * chunk;
      uint32_t seq_cycles = 0;
      uint32_t batch_cycles = 0;
      uint32_t max_launch = 0;
      uint32_t errors = 0;

      fill_pattern(MEM_L2, SRC_OFFSET, total_bytes);

      for (int pass = 0; pass < 2; pass++) {            /* pass 0 = riscaldamento */

        /* --- seq: lancio + attesa per ogni pezzo --- */
        fill_poison(MEM_L3, DST_OFFSET, total_bytes);
        uint32_t t_start = CYCLES();
        for (uint32_t i = 0; i < n; i++) {
          uint32_t src = MEM_L2 + SRC_OFFSET + i * chunk;
          uint32_t dst = MEM_L3 + DST_OFFSET + i * chunk;
          uint32_t id = idma_issue_1d(src, dst, chunk);
          if (id == 0) {
            printf("T3 n=%d seq: lancio rifiutato, mi fermo\r\n", n);
            goto fine;
          }
          if (dma_wait(id) != 0) {
            printf("T3 n=%d seq: TIMEOUT, mi fermo\r\n", n);
            goto fine;
          }
        }
        seq_cycles = CYCLES() - t_start;
        errors += count_errors(MEM_L3, DST_OFFSET, total_bytes);

        /* --- batch: lancio tutti, poi attendo solo l'ultimo (l'esecuzione e' in ordine) --- */
        fill_poison(MEM_L3, DST_OFFSET, total_bytes);
        g_retries = 0;
        max_launch = 0;
        uint32_t last_id = 0;
        t_start = CYCLES();
        for (uint32_t i = 0; i < n; i++) {
          uint32_t src = MEM_L2 + SRC_OFFSET + i * chunk;
          uint32_t dst = MEM_L3 + DST_OFFSET + i * chunk;
          uint32_t t_before = CYCLES();
          uint32_t id = dma_launch_retry(src, dst, chunk);
          uint32_t launch_time = CYCLES() - t_before;
          if (launch_time > max_launch) {
            max_launch = launch_time;
          }
          if (id == 0) {
            printf("T3 n=%d batch: lancio rifiutato anche dopo molti tentativi, mi fermo\r\n", n);
            goto fine;
          }
          last_id = id;
        }
        if (dma_wait(last_id) != 0) {
          printf("T3 n=%d batch: TIMEOUT, mi fermo\r\n", n);
          goto fine;
        }
        batch_cycles = CYCLES() - t_start;
        errors += count_errors(MEM_L3, DST_OFFSET, total_bytes);
      }

      g_errors += errors;
      printf("T3 n=%d seq=%d batch=%d seq_per=%d batch_per=%d rifiuti=%d lancio_max=%d errori=%d\r\n",
             n, seq_cycles, batch_cycles, seq_cycles / n, batch_cycles / n, g_retries, max_launch, errors);
    }
  }


  /* ======================================================================
   * T4 - GRANULARITA'
   * Sempre 8192 byte totali (L2 -> L3), spezzati in pezzi da 8192, 2048, 512,
   * 128, 32 byte. Stesso lavoro, numero di lanci crescente. Come T3 misuro
   * seq e batch. Da leggere: quanto crolla bpc (byte per ciclo) al diminuire
   * del pezzo = quanto costa ogni lancio in piu'.
   * ====================================================================== */
  {
    uint32_t chunks[5] = { 8192, 2048, 512, 128, 32 };
    uint32_t total_bytes = 8192;

    printf("--- T4 granularita' (totale %d B, L2 -> L3) ---\r\n", total_bytes);

    fill_pattern(MEM_L2, SRC_OFFSET, total_bytes);

    for (int k = 0; k < 5; k++) {
      uint32_t chunk = chunks[k];
      uint32_t n = total_bytes / chunk;
      uint32_t seq_cycles = 0;
      uint32_t batch_cycles = 0;
      uint32_t errors = 0;

      for (int pass = 0; pass < 2; pass++) {            /* pass 0 = riscaldamento */

        /* --- seq --- */
        fill_poison(MEM_L3, DST_OFFSET, total_bytes);
        uint32_t t_start = CYCLES();
        for (uint32_t i = 0; i < n; i++) {
          uint32_t src = MEM_L2 + SRC_OFFSET + i * chunk;
          uint32_t dst = MEM_L3 + DST_OFFSET + i * chunk;
          uint32_t id = idma_issue_1d(src, dst, chunk);
          if (id == 0) {
            printf("T4 chunk=%d seq: lancio rifiutato, mi fermo\r\n", chunk);
            goto fine;
          }
          if (dma_wait(id) != 0) {
            printf("T4 chunk=%d seq: TIMEOUT, mi fermo\r\n", chunk);
            goto fine;
          }
        }
        seq_cycles = CYCLES() - t_start;
        errors += count_errors(MEM_L3, DST_OFFSET, total_bytes);

        /* --- batch --- */
        fill_poison(MEM_L3, DST_OFFSET, total_bytes);
        g_retries = 0;
        uint32_t last_id = 0;
        t_start = CYCLES();
        for (uint32_t i = 0; i < n; i++) {
          uint32_t src = MEM_L2 + SRC_OFFSET + i * chunk;
          uint32_t dst = MEM_L3 + DST_OFFSET + i * chunk;
          uint32_t id = dma_launch_retry(src, dst, chunk);
          if (id == 0) {
            printf("T4 chunk=%d batch: lancio rifiutato anche dopo molti tentativi, mi fermo\r\n", chunk);
            goto fine;
          }
          last_id = id;
        }
        if (dma_wait(last_id) != 0) {
          printf("T4 chunk=%d batch: TIMEOUT, mi fermo\r\n", chunk);
          goto fine;
        }
        batch_cycles = CYCLES() - t_start;
        errors += count_errors(MEM_L3, DST_OFFSET, total_bytes);
      }

      g_errors += errors;
      uint32_t seq_bpc100 = (total_bytes * 100u) / seq_cycles;
      uint32_t batch_bpc100 = (total_bytes * 100u) / batch_cycles;
      printf("T4 chunk=%d n=%d seq=%d batch=%d seq_bpc=%d.%d%d batch_bpc=%d.%d%d rifiuti=%d errori=%d\r\n",
             chunk, n, seq_cycles, batch_cycles,
             seq_bpc100 / 100, (seq_bpc100 / 10) % 10, seq_bpc100 % 10,
             batch_bpc100 / 100, (batch_bpc100 / 10) % 10, batch_bpc100 % 10,
             g_retries, errors);
    }
  }


  /* ======================================================================
   * T5 - BLOCCANTE vs NON BLOCCANTE (sovrapposizione DMA / calcolo)
   * Trasferimento da 4096 B (L2 -> L3) e un "lavoro" di calcolo (solo registri).
   *   seq     = trasferimento, POI lavoro
   *   overlap = lancio, lavoro mentre il DMA lavora, poi attesa
   * Ripeto con lavoro = 0.5x, 1x, 2x del tempo del solo trasferimento.
   * Da leggere: guadagno = seq - overlap; efficienza = guadagno / min(lavoro,
   * trasferimento), cioe' quanto della parte piu' corta e' stato nascosto
   * (100% = nascosta del tutto). Se e' ~0 il non-bloccante qui non serve.
   * ====================================================================== */
  {
    uint32_t src = MEM_L2 + SRC_OFFSET;
    uint32_t dst = MEM_L3 + DST_OFFSET;
    uint32_t bytes = 4096;
    uint32_t work_factor_x2[3] = { 1, 2, 4 };   /* fattore x2: 1 = 0.5x, 2 = 1x, 4 = 2x */
    int reps = 4;

    printf("--- T5 bloccante vs non bloccante (%d B) ---\r\n", bytes);

    /* 1) Calibro il lavoro: quanti cicli costa un'iterazione di busy_work() */
    uint32_t t_start = CYCLES();
    busy_work(1000);
    uint32_t cycles_for_1000 = CYCLES() - t_start;
    uint32_t cycles_per_iter_x100 = cycles_for_1000 / 10u;   /* = cicli per iterazione * 100 */
    if (cycles_per_iter_x100 < 100u) {
      cycles_per_iter_x100 = 100u;
    }

    /* 2) Tempo del solo trasferimento (minimo di 'reps' prove, dopo una di riscaldamento) */
    fill_pattern(MEM_L2, SRC_OFFSET, bytes);
    uint32_t transfer_cycles = 0xFFFFFFFFu;
    for (int rep = 0; rep <= reps; rep++) {
      fill_poison(MEM_L3, DST_OFFSET, bytes);
      t_start = CYCLES();
      uint32_t id = idma_issue_1d(src, dst, bytes);
      if (id == 0 || dma_wait(id) != 0) {
        printf("T5 trasferimento di riferimento fallito, mi fermo\r\n");
        goto fine;
      }
      uint32_t total = CYCLES() - t_start;
      g_errors += count_errors(MEM_L3, DST_OFFSET, bytes);
      if (rep > 0 && total < transfer_cycles) {
        transfer_cycles = total;
      }
    }
    printf("T5 trasferimento_solo=%d cicli, busy_work=%d.%d%d cicli/iterazione\r\n",
           transfer_cycles, cycles_per_iter_x100 / 100, (cycles_per_iter_x100 / 10) % 10, cycles_per_iter_x100 % 10);

    /* 3) Tre quantita' di lavoro */
    for (int k = 0; k < 3; k++) {
      uint32_t target_cycles = transfer_cycles * work_factor_x2[k] / 2u;
      uint32_t iterations = (target_cycles * 100u) / cycles_per_iter_x100;
      uint32_t work_cycles = 0xFFFFFFFFu;
      uint32_t best_seq = 0xFFFFFFFFu;
      uint32_t best_overlap = 0xFFFFFFFFu;

      /* tempo del solo lavoro (minimo di 2 prove) */
      for (int i = 0; i < 2; i++) {
        t_start = CYCLES();
        busy_work(iterations);
        uint32_t t = CYCLES() - t_start;
        if (t < work_cycles) work_cycles = t;
      }

      for (int rep = 0; rep < reps; rep++) {
        /* --- seq: trasferimento, poi lavoro --- */
        fill_poison(MEM_L3, DST_OFFSET, bytes);
        t_start = CYCLES();
        uint32_t id = idma_issue_1d(src, dst, bytes);
        if (id == 0 || dma_wait(id) != 0) {
          printf("T5 seq fallito, mi fermo\r\n");
          goto fine;
        }
        busy_work(iterations);
        uint32_t seq_total = CYCLES() - t_start;
        g_errors += count_errors(MEM_L3, DST_OFFSET, bytes);

        /* --- overlap: lancio, lavoro, poi attesa --- */
        fill_poison(MEM_L3, DST_OFFSET, bytes);
        t_start = CYCLES();
        id = idma_issue_1d(src, dst, bytes);
        if (id == 0) {
          printf("T5 overlap: lancio rifiutato, mi fermo\r\n");
          goto fine;
        }
        busy_work(iterations);
        if (dma_wait(id) != 0) {
          printf("T5 overlap: TIMEOUT, mi fermo\r\n");
          goto fine;
        }
        uint32_t overlap_total = CYCLES() - t_start;
        g_errors += count_errors(MEM_L3, DST_OFFSET, bytes);

        if (seq_total < best_seq)         best_seq = seq_total;
        if (overlap_total < best_overlap) best_overlap = overlap_total;
      }

      int32_t gain = (int32_t)(best_seq - best_overlap);
      uint32_t shorter = (work_cycles < transfer_cycles) ? work_cycles : transfer_cycles;
      int32_t efficiency = (shorter != 0u) ? (gain * 100) / (int32_t)shorter : 0;
      printf("T5 lavoro=%d seq=%d overlap=%d guadagno=%d efficienza=%d%%\r\n",
             work_cycles, best_seq, best_overlap, gain, efficiency);
    }
  }


  /* ======================================================================
   * T6 - BACK-TO-BACK
   * 8 lanci da 512 B di fila (L2 -> L3), poi guardo QUANDO done_id avanza.
   * Da leggere: 'delta' = tempo tra un completamento e il successivo; 'totale'
   * molto minore di N*singolo = i trasferimenti sono accodati senza tempo morto.
   * (done_id puo' saltare di piu' di 1 tra due letture: e' normale se i
   * trasferimenti sono piu' rapidi del mio polling.)
   * ====================================================================== */
  {
    uint32_t chunk = 512;
    uint32_t n = 8;
    uint32_t ids[8];
    uint32_t log_id[32];
    uint32_t log_time[32];
    int n_log = 0;
    int launch_ok = 1;

    printf("--- T6 back-to-back (%d lanci da %d B) ---\r\n", n, chunk);

    fill_pattern(MEM_L2, SRC_OFFSET, n * chunk);
    fill_poison(MEM_L3, DST_OFFSET, n * chunk);

    g_retries = 0;
    uint32_t seen_done = DMA_DONE_ID;
    uint32_t t_start = CYCLES();

    for (uint32_t i = 0; i < n; i++) {
      uint32_t src = MEM_L2 + SRC_OFFSET + i * chunk;
      uint32_t dst = MEM_L3 + DST_OFFSET + i * chunk;
      ids[i] = dma_launch_retry(src, dst, chunk);
      if (ids[i] == 0) {
        printf("T6 lancio %d rifiutato anche dopo molti tentativi\r\n", i);
        launch_ok = 0;
        break;
      }
      /* una lettura di done_id dopo ogni lancio: cattura i completamenti "in corsa" */
      uint32_t d = DMA_DONE_ID;
      if (d != seen_done) {
        seen_done = d;
        log_id[n_log] = d;
        log_time[n_log] = CYCLES() - t_start;
        n_log++;
      }
    }

    if (launch_ok) {
      uint32_t t_all_launched = CYCLES() - t_start;
      uint32_t last_id = ids[n - 1];
      uint32_t spins = 0;

      /* poi controllo done_id finche' non arriva all'ultimo id */
      while ((int32_t)(seen_done - last_id) < 0) {
        uint32_t d = DMA_DONE_ID;
        if (d != seen_done) {
          seen_done = d;
          if (n_log < 32) {
            log_id[n_log] = d;
            log_time[n_log] = CYCLES() - t_start;
            n_log++;
          }
        }
        spins++;
        if (spins >= BENCH_SPIN_LIMIT) {
          g_timeout = 1;
          printf("T6 TIMEOUT, mi fermo\r\n");
          goto fine;
        }
      }
      uint32_t t_all_done = CYCLES() - t_start;
      g_errors += count_errors(MEM_L3, DST_OFFSET, n * chunk);

      printf("T6 tutti_lanciati_a=%d tutti_finiti_a=%d rifiuti=%d (id %d..%d)\r\n",
             t_all_launched, t_all_done, g_retries, ids[0], ids[n - 1]);
      for (int k = 0; k < n_log; k++) {
        uint32_t delta = (k == 0) ? log_time[k] : (log_time[k] - log_time[k - 1]);
        printf("T6 done_id=%d a=%d delta=%d\r\n", log_id[k], log_time[k], delta);
      }

      /* riferimento: un singolo trasferimento da 512 B, bloccante (minimo di 4) */
      uint32_t single_cycles = 0xFFFFFFFFu;
      for (int rep = 0; rep < 4; rep++) {
        fill_poison(MEM_L3, DST_OFFSET, chunk);
        t_start = CYCLES();
        uint32_t id = idma_issue_1d(MEM_L2 + SRC_OFFSET, MEM_L3 + DST_OFFSET, chunk);
        if (id == 0 || dma_wait(id) != 0) {
          printf("T6 riferimento fallito, mi fermo\r\n");
          goto fine;
        }
        uint32_t total = CYCLES() - t_start;
        if (total < single_cycles) single_cycles = total;
      }
      printf("T6 singolo=%d N*singolo=%d\r\n", single_cycles, single_cycles * n);
    }
  }


#if TEST_2D
  /* ======================================================================
   * T6b - 2D HARDWARE vs 2D EMULATO   (solo con TEST_2D=1)
   * 8 righe da 256 B, sorgente contigua, destinazione con passo 512.
   * hw   = un solo lancio con i registri ND (reps, stride)
   * emul = 8 lanci 1D separati
   * ATTENZIONE: il valore scritto in conf (bit 10-11 = ND) e' quello che usavi
   * nei tuoi test (0x3<<10); se questa istanza ha un layout diverso il lancio
   * viene rifiutato (id = 0) e lo dice. I registri vengono ripristinati alla fine.
   * ====================================================================== */
  {
    uint32_t rows = 8;
    uint32_t row_bytes = 256;
    uint32_t dst_stride = 512;

    printf("--- T6b 2D hardware vs emulato (%d righe da %d B, passo destinazione %d) ---\r\n",
           rows, row_bytes, dst_stride);

    /* salvo i registri che sto per cambiare */
    uint32_t saved_conf = IDMA_REG(IDMA_CONF);
    uint32_t saved_reps2 = IDMA_REG(IDMA_REPS_2_LOW);
    uint32_t saved_reps3 = IDMA_REG(IDMA_REPS_3_LOW);
    uint32_t saved_src_stride2 = IDMA_REG(IDMA_SRC_STRIDE_2_LOW);
    uint32_t saved_dst_stride2 = IDMA_REG(IDMA_DST_STRIDE_2_LOW);

    fill_pattern(MEM_L2, SRC_OFFSET, rows * row_bytes);
    fill_poison(MEM_L3, DST_OFFSET, rows * dst_stride);

    /* --- 2D hardware: scrivo i parametri e leggo NEXT_ID(0) (la lettura lancia) --- */
    uint32_t t_start = CYCLES();
    IDMA_REG(IDMA_SRC_ADDR_LOW)      = MEM_L2 + SRC_OFFSET;
    IDMA_REG(IDMA_DST_ADDR_LOW)      = MEM_L3 + DST_OFFSET;
    IDMA_REG(IDMA_LENGTH_LOW)        = row_bytes;
    IDMA_REG(IDMA_SRC_STRIDE_2_LOW)  = row_bytes;
    IDMA_REG(IDMA_DST_STRIDE_2_LOW)  = dst_stride;
    IDMA_REG(IDMA_REPS_2_LOW)        = rows;
    IDMA_REG(IDMA_REPS_3_LOW)        = 1;
    IDMA_REG(IDMA_CONF)              = saved_conf | (0x3u << 10);
    uint32_t id = IDMA_REG(IDMA_NEXT_ID(0));
    int wait_result = (id != 0) ? dma_wait(id) : -2;
    uint32_t hw_cycles = CYCLES() - t_start;

    uint32_t errors = 0;
    if (id != 0 && wait_result == 0) {
      for (uint32_t r = 0; r < rows; r++) {
        for (uint32_t k = 0; k < row_bytes / 4u; k++) {
          uint32_t got = *cpu_word(MEM_L3, DST_OFFSET + r * dst_stride, k);
          if (got != TEST_PATTERN(r * (row_bytes / 4u) + k)) {
            errors++;
          }
        }
      }
    }

    /* ripristino i registri */
    IDMA_REG(IDMA_CONF)              = saved_conf;
    IDMA_REG(IDMA_REPS_2_LOW)        = saved_reps2;
    IDMA_REG(IDMA_REPS_3_LOW)        = saved_reps3;
    IDMA_REG(IDMA_SRC_STRIDE_2_LOW)  = saved_src_stride2;
    IDMA_REG(IDMA_DST_STRIDE_2_LOW)  = saved_dst_stride2;

    if (id == 0) {
      printf("T6b hw2d: lancio RIFIUTATO (id=0): layout di conf/reps non valido per questa istanza\r\n");
    } else {
      printf("T6b hw2d id=%d wait=%d cicli=%d errori=%d\r\n", id, wait_result, hw_cycles, errors);
    }
    g_errors += errors;
    if (g_timeout) goto fine;

    /* --- 2D emulato: 8 lanci 1D, uno per riga --- */
    fill_poison(MEM_L3, DST_OFFSET, rows * dst_stride);
    g_retries = 0;
    uint32_t last_id = 0;
    t_start = CYCLES();
    for (uint32_t r = 0; r < rows; r++) {
      last_id = dma_launch_retry(MEM_L2 + SRC_OFFSET + r * row_bytes,
                                 MEM_L3 + DST_OFFSET + r * dst_stride, row_bytes);
      if (last_id == 0) break;
    }
    if (last_id != 0) {
      dma_wait(last_id);
    }
    printf("T6b emulato cicli=%d rifiuti=%d\r\n", CYCLES() - t_start, g_retries);
    if (g_timeout) goto fine;
  }
#endif


  /* ======================================================================
   * T7 - NOTIFICA DEL COMPLETAMENTO
   * Trasferimento da 4096 B (L2 -> L3); aspetto la fine controllando done_id
   * in due modi: senza pause (P=0) oppure con una pausa di P iterazioni tra un
   * controllo e l'altro. Il tempo totale include il lancio.
   * Da leggere: 'polls' = quante volte ho letto done_id (traffico sul bus e
   * CPU occupata); 'ritardo' = quanto piu' tardi me ne accorgo rispetto al
   * polling stretto. Piu' pausa = meno letture ma reazione piu' lenta.
   * Un interrupt di completamento dell'iDMA non risulta cablato: non misurato.
   * ====================================================================== */
  {
    uint32_t src = MEM_L2 + SRC_OFFSET;
    uint32_t dst = MEM_L3 + DST_OFFSET;
    uint32_t bytes = 4096;
    uint32_t pauses[4] = { 0, 20, 200, 2000 };
    int reps = 4;
    uint32_t baseline = 0;

    printf("--- T7 notifica (%d B, polling con pausa) ---\r\n", bytes);

    fill_pattern(MEM_L2, SRC_OFFSET, bytes);

    for (int k = 0; k < 4; k++) {
      uint32_t pause = pauses[k];
      uint32_t best_total = 0xFFFFFFFFu;
      uint32_t best_polls = 0;

      for (int rep = 0; rep < reps; rep++) {
        fill_poison(MEM_L3, DST_OFFSET, bytes);

        uint32_t t_start = CYCLES();
        uint32_t id = idma_issue_1d(src, dst, bytes);
        if (id == 0) {
          printf("T7 lancio rifiutato, mi fermo\r\n");
          goto fine;
        }

        uint32_t polls = 0;
        while ((int32_t)(DMA_DONE_ID - id) < 0) {
          polls++;
          for (uint32_t j = 0; j < pause; j++) {
            asm volatile("nop");
          }
          if (polls >= BENCH_SPIN_LIMIT) {
            g_timeout = 1;
            printf("T7 TIMEOUT, mi fermo\r\n");
            goto fine;
          }
        }
        uint32_t total = CYCLES() - t_start;

        g_errors += count_errors(MEM_L3, DST_OFFSET, bytes);
        if (total < best_total) {
          best_total = total;
          best_polls = polls;
        }
      }

      if (k == 0) {
        baseline = best_total;
      }
      printf("T7 pausa=%d totale=%d polls=%d ritardo_rispetto_a_stretto=%d\r\n",
             pause, best_total, best_polls, (int32_t)(best_total - baseline));
    }
    printf("T7 completamento con interrupt/callback: non misurato (nessun interrupt iDMA noto)\r\n");
  }


  /* ======================================================================
   * T8 - OUTSTANDING: QUANTI LANCI CONSECUTIVI ACCETTA L'HARDWARE
   * Fino a 16 lanci da 512 B di fila SENZA aspettare e SENZA riprovare. Il
   * primo lancio rifiutato (id = 0) indica la profondita' della coda; un
   * lancio molto piu' lento degli altri indica che il lancio si e' bloccato in
   * attesa di spazio. Poi sondo gli stream 1..3: next_id = 0 significa che
   * quello stream non esiste in questa istanza.
   * ====================================================================== */
  {
    uint32_t chunk = 512;
    uint32_t ids[16];
    uint32_t launch_time[16];
    uint32_t accepted = 0;
    uint32_t first_refused = 0xFFFFFFFFu;

    printf("--- T8 outstanding (fino a 16 lanci da %d B senza aspettare) ---\r\n", chunk);

    fill_pattern(MEM_L2, SRC_OFFSET, 16 * chunk);
    fill_poison(MEM_L3, DST_OFFSET, 16 * chunk);

    uint32_t t_start = CYCLES();
    for (uint32_t i = 0; i < 16; i++) {
      uint32_t src = MEM_L2 + SRC_OFFSET + i * chunk;
      uint32_t dst = MEM_L3 + DST_OFFSET + i * chunk;
      uint32_t t_before = CYCLES();
      uint32_t id = idma_issue_1d(src, dst, chunk);
      launch_time[i] = CYCLES() - t_before;
      ids[i] = id;
      if (id == 0) {
        first_refused = i;
        break;
      }
      accepted++;
    }
    uint32_t t_all_launched = CYCLES() - t_start;

    if (accepted > 0 && dma_wait(ids[accepted - 1]) != 0) {
      printf("T8 TIMEOUT, mi fermo\r\n");
      goto fine;
    }
    uint32_t t_all_done = CYCLES() - t_start;

    uint32_t errors = count_errors(MEM_L3, DST_OFFSET, accepted * chunk);
    g_errors += errors;

    for (uint32_t i = 0; i < 16; i++) {
      if (i >= accepted && i != first_refused) {
        break;
      }
      printf("T8 lancio#%d id=%d cicli=%d\r\n", i, ids[i], launch_time[i]);
    }
    printf("T8 accettati=%d primo_rifiutato=%d tutti_lanciati_a=%d tutti_finiti_a=%d errori=%d\r\n",
           accepted, (first_refused == 0xFFFFFFFFu) ? -1 : (int)first_refused,
           t_all_launched, t_all_done, errors);

    /* --- sonda degli altri stream ---
     * Riuso conf e reps lasciati dalla libreria nell'ultimo lancio e cambio solo
     * sorgente, destinazione e lunghezza (4 byte, in una zona di L3 che non uso). */
    printf("T8 sonda stream 1..3 (next_id=0 => stream non presente):\r\n");
    for (int n = 1; n <= 3; n++) {
      IDMA_REG(IDMA_SRC_ADDR_LOW) = MEM_L2 + SRC_OFFSET;
      IDMA_REG(IDMA_DST_ADDR_LOW) = MEM_L3 + DST_OFFSET + 0x1000u;
      IDMA_REG(IDMA_LENGTH_LOW)   = 4;
      uint32_t next_id = IDMA_REG(IDMA_NEXT_ID(n));           /* la lettura lancia sullo stream n */
      for (volatile int j = 0; j < 2000; j++) { }              /* piccola pausa */
      uint32_t done_id = IDMA_REG(IDMA_DONE_ID(n));
      printf("T8 stream%d: next_id=%d done_id=%d\r\n", n, next_id, done_id);
    }
  }


  /* ======================================================================
   * T9 - INITIATOR
   * ====================================================================== */
  printf("--- T9 initiator ---\r\n");
  printf("T9 questo programma usa solo Ibex (OpenTitan) come initiator. CVA6 e i core del cluster\r\n");
  printf("T9 vanno misurati con un programma equivalente sul loro lato. Le combinazioni di\r\n");
  printf("T9 memoria sorgente/destinazione sono coperte da T2.\r\n");


fine:
  printf("=== FINE: errori sui dati=%d timeout=%d ===\r\n", g_errors, g_timeout);
  for (;;) {
    BENCH_HALT();
  }
  return 0;
}

void external_irq_handler(){
  
}