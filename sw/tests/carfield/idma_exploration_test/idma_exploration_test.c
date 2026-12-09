/*
 * iDMA microbenchmark (OpenTitan / Ibex)
 *
 * Test eseguiti (ognuno stampa righe "Tn chiave=valore" facili da importare):
 *   T0  sanity check: il lancio funziona, done_id avanza, i dati arrivano
 *   T1  transfer size          (L2 -> L3, bloccante)
 *   T2  source/destination     (matrice tra i 4 endpoint, piccolo e grande)
 *   T3  numero di transazioni  (sequenziali bloccanti vs "lancia tutti")
 *   T4  granularita'           (stesso volume, chunk sempre piu' piccoli)
 *   T5  blocking vs non-blocking (sovrapposizione DMA / calcolo)
 *   T6  back-to-back           (intervallo tra completamenti consecutivi)
 *   T7  notifica               (polling stretto vs polling a intervalli)
 *   T8  outstanding            (quanti lanci consecutivi accetta l'hardware)
 *   T9  initiator              (nota: solo Ibex e' testabile da qui)
 *
 * Endpoint (vista DMA, indirizzi contigui):
 *   EP0 = L2      @ 0x78000000
 *   EP1 = L3      @ 0x80000000
 *   EP2 = L1      @ 0x50000000  (L1 del cluster)
 *   EP3 = TCDM OT @ 0xfff00000  (la CPU la vede con stride x4, vedi EPT[].scale)
 *
 * Tempi: ibex_mcycle_read() (cicli). Nessun printf dentro le sezioni misurate.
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

#define TIMEOUT 4000000u

/* ---- Memorie (indirizzi visti dal DMA) ---- */
#define L2_BASE    0x78000000u
#define L3_BASE    0x80000000u
#define L1_BASE    0x50000000u   /* L1 del cluster */
#define TCDM_BASE  0xfff00000u   /* TCDM di OpenTitan */

#define POISON 0XDEADBEEF

/* ---- Cicli ---- */
#define CYCLES()  ((uint32_t)ibex_mcycle_read())

#define WHITELINE(n) do { for (int wl_i = 0; wl_i < (n); wl_i++) { printf("\r\n"); } } while (0)

/*Helper functions*/

void poison_memory(uint32_t address, uint32_t size){
    volatile uint32_t *p = (volatile uint32_t *)address;
    for (uint32_t i = 0; i < size / 4; i++) {
        p[i] = POISON;
    }
}

void poison_tcdm(uint32_t address, uint32_t size){
    volatile uint32_t *p = (volatile uint32_t *)address;
    for (uint32_t i = 0; i < size / 4; i++) {
        p[i*4] = POISON;
    }
}

void fill_memory(uint32_t address, uint32_t size){
    volatile uint32_t *p = (volatile uint32_t *)address;
    for (uint32_t i = 0; i < size / 4; i++) {
        p[i] = i;
    }
}

void fill_tcdm(uint32_t address, uint32_t size){
    volatile uint32_t *p = (volatile uint32_t *)address;
    for (uint32_t i = 0; i < size / 4; i++) {
        p[i*4] = i;
    }
}


uint32_t check_tcdm(uint32_t address, uint32_t size){
    volatile uint32_t *p = (volatile uint32_t *)address;
    uint32_t errors = 0;
    uint32_t not_written = 0;
    const uint32_t max_printed = 8;      // per non inondare la UART

    for (uint32_t i = 0; i < size / 4; i++) {
        uint32_t value = p[i*4];           // una sola lettura per word
        if (value != i) {                // fill_memory scrive p[i] = i
            errors++;
            if (value == POISON) {
                not_written++;
            }
            if (errors <= max_printed) {
                printf("  word %d @0x%x: letto 0x%x, atteso 0x%x", i, (uint32_t)&p[i*4], value, i);
                if (value == POISON) {
                    printf(" (mai scritta)");
                }
                printf("\r\n");
            }
        }
    }

    if (errors > max_printed) {
        printf("  ... altri %d errori non stampati\r\n", errors - max_printed);
    }
    if (errors > 0) {
        printf("  totale: %d errori, di cui %d word mai scritte (ancora POISON)\r\n", errors, not_written);
    }
    return errors;
}

uint32_t check_errors(uint32_t address, uint32_t size){
    volatile uint32_t *p = (volatile uint32_t *)address;
    uint32_t errors = 0;
    uint32_t not_written = 0;
    const uint32_t max_printed = 8;      // per non inondare la UART

    for (uint32_t i = 0; i < size / 4; i++) {
        uint32_t value = p[i];           // una sola lettura per word
        if (value != i) {                // fill_memory scrive p[i] = i
            errors++;
            if (value == POISON) {
                not_written++;
            }
            if (errors <= max_printed) {
                printf("  word %d @0x%x: letto 0x%x, atteso 0x%x", i, (uint32_t)&p[i], value, i);
                if (value == POISON) {
                    printf(" (mai scritta)");
                }
                printf("\r\n");
            }
        }
    }

    if (errors > max_printed) {
        printf("  ... altri %d errori non stampati\r\n", errors - max_printed);
    }
    if (errors > 0) {
        printf("  totale: %d errori, di cui %d word mai scritte (ancora POISON)\r\n", errors, not_written);
    }
    return errors;
}

//Helper variables
uint32_t timer_start,elapsed_cycles,errors;

//Test functions

void test_result(uint32_t elapsed_cycles, uint32_t errors, uint32_t timeout){
    if(timeout){
        printf("Timeout time exceeded...\r\n");
    }
    else{
        if(errors == 0){
            printf("Transfer complete with no errors, cycles = %d\r\n",elapsed_cycles);
        }
        else{
            printf("%d errors found...\r\n",errors);
        }
    }
}

int T1(){

    printf("--- TEST 1 : REACHABILITY AND SANITY ---\r\n");

    //L2 -> L3
    printf("DIRECTION : L2->L3, SIZE : 4KB\r\n");

    poison_memory(L3_BASE,4096);
    fill_memory(L2_BASE,4096);

    timer_start = CYCLES();

    uint32_t id = idma_issue_1d(L2_BASE,L3_BASE,4096);
    int timeout = dma_wait_timeout(id,TIMEOUT);
    elapsed_cycles = CYCLES() - timer_start;
    errors = check_errors(L3_BASE,4096);
    test_result(elapsed_cycles,errors,timeout);

    //L3 -> L2
    printf("DIRECTION : L3->L2, SIZE : 4KB\r\n");

    poison_memory(L2_BASE,4096);
    fill_memory(L3_BASE,4096);

    timer_start = CYCLES();

    id = idma_issue_1d(L3_BASE,L2_BASE,4096);
    if(id == 0)
        return -1;
    timeout = dma_wait_timeout(id,TIMEOUT);
    elapsed_cycles = CYCLES() - timer_start;
    errors = check_errors(L2_BASE,4096);
    test_result(elapsed_cycles,errors,timeout);

    //L2 -> TCDM
    printf("DIRECTION : L2->TCDM, SIZE : 4KB\r\n");

    poison_tcdm(TCDM_BASE,4096);
    fill_memory(L2_BASE,4096);

    timer_start = CYCLES();

    id = idma_issue_1d(L2_BASE,TCDM_BASE,4096);
    if(id == 0)
        return -1;
    timeout = dma_wait_timeout(id,TIMEOUT);
    elapsed_cycles = CYCLES() - timer_start;
    errors = check_tcdm(TCDM_BASE,4096);
    test_result(elapsed_cycles,errors,timeout);

    //TCDM->L2
    printf("DIRECTION : TCDM->L2, SIZE : 4KB\r\n");

    poison_memory(L2_BASE,4096);
    fill_tcdm(TCDM_BASE,4096);

    timer_start = CYCLES();

    id = idma_issue_1d(TCDM_BASE,L2_BASE,4096);
    if(id == 0)
        return -1;
    timeout = dma_wait_timeout(id,TIMEOUT);
    elapsed_cycles = CYCLES() - timer_start;
    errors = check_errors(L2_BASE,4096);
    test_result(elapsed_cycles,errors,timeout);

    //L1 -> TCDM
    printf("DIRECTION : L1->TCDM, SIZE : 4KB\r\n");

    poison_tcdm(TCDM_BASE,4096);
    fill_memory(L1_BASE,4096);

    timer_start = CYCLES();

    id = idma_issue_1d(L1_BASE,TCDM_BASE,4096);
    if(id == 0)
        return -1;
    timeout = dma_wait_timeout(id,TIMEOUT);
    elapsed_cycles = CYCLES() - timer_start;
    errors = check_tcdm(TCDM_BASE,4096);
    test_result(elapsed_cycles,errors,timeout);

    //TCDM->L1
    printf("DIRECTION : TCDM->L1, SIZE : 4KB\r\n");

    poison_memory(L1_BASE,4096);
    fill_tcdm(TCDM_BASE,4096);

    timer_start = CYCLES();

    id = idma_issue_1d(TCDM_BASE,L1_BASE,4096);
    if(id == 0)
        return -1;
    timeout = dma_wait_timeout(id,TIMEOUT);
    elapsed_cycles = CYCLES() - timer_start;
    errors = check_errors(L1_BASE,4096);
    test_result(elapsed_cycles,errors,timeout);

    //L2->L1
    printf("DIRECTION : L2->L1, SIZE : 4KB\r\n");

    poison_memory(L1_BASE,4096);
    fill_memory(L2_BASE,4096);

    timer_start = CYCLES();

    id = idma_issue_1d(L2_BASE,L1_BASE,4096);
    if(id == 0)
        return -1;
    timeout = dma_wait_timeout(id,TIMEOUT);
    elapsed_cycles = CYCLES() - timer_start;
    errors = check_errors(L1_BASE,4096);
    test_result(elapsed_cycles,errors,timeout);

    
    //L1->L2
    printf("DIRECTION : L1->L2, SIZE : 4KB\r\n");

    poison_memory(L2_BASE,4096);
    fill_memory(L1_BASE,4096);

    timer_start = CYCLES();

    id = idma_issue_1d(L1_BASE,L2_BASE,4096);
    if(id == 0)
        return -1;
    timeout = dma_wait_timeout(id,TIMEOUT);
    elapsed_cycles = CYCLES() - timer_start;
    errors = check_errors(L2_BASE,4096);
    test_result(elapsed_cycles,errors,timeout);

    return 0;

}

#define REPS 8   // ripetizioni misurate per ogni punto (dopo 1 di riscaldamento)

// Misura un punto: trasferimento src->dst di 'size' byte.
// Ritorna 0 ok, -1 lancio rifiutato (salto la direzione), -2 timeout (DMA bloccato: mi fermo).
// Scrive in *min_out il minimo dei cicli.
int measure_point(uint32_t src, uint32_t dst, uint32_t size, uint32_t *min_out){
    uint32_t min_cycles = 0xFFFFFFFF;
    uint32_t sum_cycles = 0;
    uint32_t total_errors = 0;

    // la sorgente non viene modificata dal DMA: la riempio una volta per dimensione
    if(src == TCDM_BASE) fill_tcdm(src, size);
    else                 fill_memory(src, size);

    for(int rep = 0; rep <= REPS; rep++){           // rep 0 = riscaldamento, non conta

        if(dst == TCDM_BASE) poison_tcdm(dst, size);
        else                 poison_memory(dst, size);

        uint32_t t0 = CYCLES();
        uint32_t id = idma_issue_1d(src, dst, size);
        if(id == 0){
            printf("  size=%d: launch rejected (id = 0)\r\n", size);
            return -1;
        }
        int timeout = dma_wait_timeout(id, TIMEOUT);
        uint32_t elapsed = CYCLES() - t0;           // subito dopo la wait, prima della verifica

        if(timeout){
            printf("  size=%d: TIMEOUT\r\n", size);
            return -2;
        }

        if(dst == TCDM_BASE) total_errors += check_tcdm(dst, size);
        else                 total_errors += check_errors(dst, size);

        if(rep == 0) continue;                      // scarto il riscaldamento
        sum_cycles += elapsed;
        if(elapsed < min_cycles) min_cycles = elapsed;
    }

    uint32_t avg_cycles = sum_cycles / REPS;
    uint32_t bpc100 = (size * 100) / min_cycles;    // byte per ciclo x 100

    printf("  size=%d min=%d avg=%d bpc=%d.%d%d errors=%d\r\n",
           size, min_cycles, avg_cycles,
           bpc100 / 100, (bpc100 / 10) % 10, bpc100 % 10, total_errors);

    *min_out = min_cycles;
    return 0;
}

// Una direzione: tutte le dimensioni, poi stima di overhead e banda.
int sweep_sizes(uint32_t src, uint32_t dst){
    uint32_t sizes[7] = {4, 16, 64, 256, 1024, 4096, 8192};
    uint32_t min_first = 0, min_last = 0;

    for(int k = 0; k < 7; k++){
        uint32_t min_cycles = 0;
        int r = measure_point(src, dst, sizes[k], &min_cycles);
        if(r != 0) return r;                        // -1 rifiutato, -2 timeout
        if(k == 0) min_first = min_cycles;
        if(k == 6) min_last  = min_cycles;
    }

    if(min_last > min_first){
        uint32_t bw100 = ((sizes[6] - sizes[0]) * 100) / (min_last - min_first);
        printf("  estimate: fixed overhead ~ %d cycles, asymptotic bandwidth ~ %d.%d%d byte/cycle\r\n",
               min_first, bw100 / 100, (bw100 / 10) % 10, bw100 % 10);
    }
    return 0;
}

int T2(){

    printf("--- TEST 2 : LATENCY VS SIZE, ALL DIRECTIONS ---\r\n");
    printf("(1 warm-up + %d measured runs per point: min and average)\r\n", REPS);

    // L2 <-> L3
    WHITELINE(1);
    printf("DIRECTION : L2->L3\r\n");
    if(sweep_sizes(L2_BASE, L3_BASE) == -2) return -1;

    WHITELINE(1);
    printf("DIRECTION : L3->L2\r\n");
    if(sweep_sizes(L3_BASE, L2_BASE) == -2) return -1;

    // TCDM
    WHITELINE(1);
    printf("DIRECTION : L2->TCDM\r\n");
    if(sweep_sizes(L2_BASE, TCDM_BASE) == -2) return -1;

    WHITELINE(1);
    printf("DIRECTION : TCDM->L2\r\n");
    if(sweep_sizes(TCDM_BASE, L2_BASE) == -2) return -1;

    WHITELINE(1);
    printf("DIRECTION : L3->TCDM\r\n");
    if(sweep_sizes(L3_BASE, TCDM_BASE) == -2) return -1;

    WHITELINE(1);
    printf("DIRECTION : TCDM->L3\r\n");
    if(sweep_sizes(TCDM_BASE, L3_BASE) == -2) return -1;

    // L1 (cluster): per ultime, se non e' raggiungibile puo' piantare il core
    WHITELINE(1);
    printf("DIRECTION : L1->TCDM\r\n");
    if(sweep_sizes(L1_BASE, TCDM_BASE) == -2) return -1;

    WHITELINE(1);
    printf("DIRECTION : TCDM->L1\r\n");
    if(sweep_sizes(TCDM_BASE, L1_BASE) == -2) return -1;

    WHITELINE(1);
    printf("DIRECTION : L2->L1\r\n");
    if(sweep_sizes(L2_BASE, L1_BASE) == -2) return -1;

    WHITELINE(1);
    printf("DIRECTION : L1->L2\r\n");
    if(sweep_sizes(L1_BASE, L2_BASE) == -2) return -1;

    WHITELINE(1);
    printf("DIRECTION : L3->L1\r\n");
    if(sweep_sizes(L3_BASE, L1_BASE) == -2) return -1;

    WHITELINE(1);
    printf("DIRECTION : L1->L3\r\n");
    if(sweep_sizes(L1_BASE, L3_BASE) == -2) return -1;

    return 0;
}

#define NUM_TEST 10

int main(void){

    astral_uart_init(50000000, 115200);  /* custom silicon_creator/rom/uart.h */
    printf("--- STARTING iDMA FUNCTIONALITY AND BENCHMARK TEST ---\r\n");

    int res[NUM_TEST];



    for(int i = 0; i < NUM_TEST;i++){
        res[i] = 1;
    }

    //Test 1
    res[0] = T1();

    res[1] = T2();

    printf("\r\n--- TEST SUITE RESULTS ---\r\n");

    for(int i = 0; i < NUM_TEST;i++){
        if(res[i] == -1){
            printf("🔴TEST %d FAILED!!!\r\n",i);
        }
        else if(res[i] == 1){
            printf("🟡TEST %d SKIPPED!!!\r\n",i);
        }
        else{
            printf("🟢TEST %d PASSED!!!\r\n",i);
        }
    }

}

void external_irq_handler(){

}