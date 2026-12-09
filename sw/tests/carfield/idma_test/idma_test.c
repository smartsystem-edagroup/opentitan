// Copyright (c) 2022 ETH Zurich and University of Bologna
// Copyright and related rights are licensed under the Solderpad Hardware
// License, Version 0.51 (the "License"); you may not use this file except in
// compliance with the License.  You may obtain a copy of the License at
// http://solderpad.org/licenses/SHL-0.51. Unless required by applicable law
// or agreed to in writing, software, hardware and materials distributed under
// this License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
// CONDITIONS OF ANY KIND, either express or implied. See the License for the
// specific language governing permissions and limitations under the License.
//
//

#include <stdbool.h>
#include "mbox.h"
#include <stdint.h>

#include "hw/top_earlgrey/sw/autogen/top_earlgrey.h"

#include "sw/device/silicon_creator/rom/uart.h"
#include "sw/device/silicon_creator/rom/string_lib.h"
#include "idma.h"

#define PLIC_PRIO_BASE    0xC8000000u
#define PLIC_ENABLE_BASE  0xC8002000u
#define PLIC_CLAIM_COMPLETE ((volatile uint32_t *)0xC8200004)

#define CLUSTER_SPM_BASE_ADDR 0x50000000
#define CLUSTER_SPM_END_ADDR (CLUSTER_SPM_BASE_ADDR + 0x20000)


#define IDMA_SRC_ADDR_OFFSET         0x000000d8
#define IDMA_DST_ADDR_OFFSET         0x000000d0
#define IDMA_LENGTH_OFFSET           0x000000e0
#define IDMA_NEXT_ID_OFFSET          0x00000044
#define IDMA_DONE_ID_OFFSET          0x00000084
#define IDMA_REPS_2                  0x000000f8
#define IDMA_REPS_3                  0x00000110
#define IDMA_CONF                    0x00000000
#define EOC                          0xc11c0018


//Cluster EU management
#define IDMA_EVENT                            0x0

#define ARCHI_CLUSTER_PERIPHERALS_GLOBAL_ADDR 0x50200000
#define ARCHI_EU_OFFSET                       0x00000800
#define EU_SW_EVENTS_AREA_BASE                0x0600
#define EU_CORE_TRIGG_SW_EVENT                0x00



#define CLUSTER_TARGET_EVENT(event)           (event << 2)
#define CLUSTER_TARGET_CORE                   0x0
#define CLUSTER_TARGET_CORE_MASK              (1 << CLUSTER_TARGET_CORE)



/* iDMA 32-3D Register Map */

// Registro di Configurazione Generale
#define IDMA_CONF                0x000  // Configurazione DMA (Protocolli, Burst, ND)

// Registri di Stato (0-15) - Offset 0x4 a 0x40
#define IDMA_STATUS_BASE         0x004
#define IDMA_STATUS(n)           (IDMA_STATUS_BASE + ((n) 0x4)) // n: 0-15

// Lancio Trasferimento / Next ID (0-15) - Offset 0x44 a 0x80
#define IDMA_NEXT_ID_BASE        0x044
#define IDMA_NEXT_ID(n)          (IDMA_NEXT_ID_BASE + ((n) * 0x4)) // n: 0-15

// ID Transazioni Completate (0-15) - Offset 0x84 a 0xC0
#define IDMA_DONE_ID_BASE        0x084
#define IDMA_DONE_ID(n)          (IDMA_DONE_ID_BASE + ((n) * 0x4)) // n: 0-15

// Parametri Indirizzamento e Lunghezza (1D)
#define IDMA_DST_ADDR_LOW        0x0D0  // Indirizzo Destinazione (Base)
#define IDMA_SRC_ADDR_LOW        0x0D8  // Indirizzo Sorgente (Base)
#define IDMA_LENGTH_LOW          0x0E0  // Lunghezza trasferimento 1D (Byte)

// Parametri Dimensione 2 (2D)
#define IDMA_DST_STRIDE_2_LOW    0x0E8  // Stride Destinazione Dimensione 2
#define IDMA_SRC_STRIDE_2_LOW    0x0F0  // Stride Sorgente Dimensione 2
#define IDMA_REPS_2_LOW          0x0F8  // Ripetizioni Dimensione 2

// Parametri Dimensione 3 (3D)
#define IDMA_DST_STRIDE_3_LOW    0x100  // Stride Destinazione Dimensione 3
#define IDMA_SRC_STRIDE_3_LOW    0x108  // Stride Sorgente Dimensione 3
#define IDMA_REPS_3_LOW          0x110  // Ripetizioni Dimensione 3

/* Maschere Bit Utili per IDMA_CONF */
#define IDMA_CONF_ENABLE_ND_MASK (0x1 << 10)
#define IDMA_CONF_DECOUPLE_RW    (1 << 1)
#define IDMA_CONF_DECOUPLE_AW    (1 << 0)

typedef struct memory_transfer_operation {
  void *src;      
  void *dst;      
  uint32_t size;  
  uint32_t src_stride;
  uint32_t dst_stride;
  uint32_t repetitions;  
  uint32_t size_1d;
} memory_transfer_operation_t;


#define L2_BASE          0x78000000
#define L3_BASE          0x80000000


#define IDMA_BASE      0xfef00000
#define TCDM_BASE      0xfff00000
#define PLIC_MAX_SOURCES  160

/**
 * Trasferimento DMA 2D
 * @param src_addr    Indirizzo sorgente (L2, TCDM, ecc.)
 * @param dst_addr    Indirizzo destinazione (L3, SPM, ecc.)
 * @param line_len    Numero di BYTE da copiare per ogni riga
 * @param src_stride  Salto in BYTE tra l'inizio di una riga sorgente e la successiva
 * @param dst_stride  Salto in BYTE tra l'inizio di una riga destinazione e la successiva
 * @param num_lines   Numero totale di righe (reps)
 * @return            ID della transazione per il monitoraggio
 */
int issue_idma_2d_transfer(uint32_t src_addr, uint32_t dst_addr, 
                           uint32_t line_len, uint32_t src_stride, 
                           uint32_t dst_stride, uint32_t num_lines) {
    
    // 1. Configurazione globale (Registro CONF)
    // Bit 11:10 = 01 (Attiva modalità 2D)
    // Bit 9:7   = 011 (Burst destinazione 8 word - opzionale ma consigliato)
    // Bit 6:4   = 011 (Burst sorgente 8 word)
    // Bit 1     = 1   (Decouple RW per massimizzare il throughput)
    uint32_t conf_val = (1 << 10) | (3 << 7) | (3 << 4) | (1 << 1);
    *(volatile uint32_t *)(IDMA_BASE + IDMA_CONF) = conf_val;

    // 2. Impostazione Indirizzi Base
    *(volatile uint32_t *)(IDMA_BASE + IDMA_SRC_ADDR_LOW) = src_addr;
    *(volatile uint32_t *)(IDMA_BASE + IDMA_DST_ADDR_LOW) = dst_addr;

    // 3. Impostazione Lunghezza della singola riga
    *(volatile uint32_t *)(IDMA_BASE + IDMA_LENGTH_LOW) = line_len;

    // 4. Impostazione Geometria 2D (Stride e Ripetizioni)
    *(volatile uint32_t *)(IDMA_BASE + IDMA_SRC_STRIDE_2_LOW) = src_stride;
    *(volatile uint32_t *)(IDMA_BASE + IDMA_DST_STRIDE_2_LOW) = dst_stride;
    *(volatile uint32_t *)(IDMA_BASE + IDMA_REPS_2_LOW)      = num_lines;

    // 5. Memory Barrier (opzionale ma buona pratica)
    // Assicura che tutte le scritture ai registri siano completate prima del lancio
    asm volatile("fence ow, ow" ::: "memory");

    // 6. LANCIO: Lettura del Next ID
    // Questa operazione fa lo "snapshot" dei registri sopra e avvia il motore
    int transaction_id = *(volatile uint32_t *)(IDMA_BASE + IDMA_NEXT_ID_BASE);

    return transaction_id;
}

//Cluster EU utility functions
static inline uint32_t eu_evt_trig_cluster_addr(int event){
  return ARCHI_CLUSTER_PERIPHERALS_GLOBAL_ADDR + ARCHI_EU_OFFSET + EU_SW_EVENTS_AREA_BASE + EU_CORE_TRIGG_SW_EVENT + (event << 2);
}


//iDMA utility functions

// void wait_for_idma_eot(int next_id){
//     volatile uint32_t *ptr;
//     ptr = (uint32_t *) (IDMA_BASE + IDMA_DONE_ID_OFFSET) ;
//     while(*ptr!=next_id)
//       asm volatile("nop");
// }

// void wait_for_idma_eot_stream(int next_id,uint32_t stream){
//     volatile uint32_t *ptr;
//     ptr = (uint32_t *) (IDMA_BASE + IDMA_DONE_ID(stream)) ;
//     while(*ptr!=next_id)
//       asm volatile("nop");
// }

int issue_idma_transaction(uint32_t src_addr, uint32_t dst_addr, uint32_t num_bytes){
    volatile uint32_t * ptr;
    ptr = (uint32_t *) (IDMA_BASE + IDMA_SRC_ADDR_LOW);
    *ptr = src_addr;
    ptr = (uint32_t *) (IDMA_BASE + IDMA_DST_ADDR_LOW);
    *ptr = dst_addr;
    ptr = (uint32_t *) (IDMA_BASE + IDMA_LENGTH_LOW);
    *ptr = num_bytes;
    ptr = (uint32_t *) (IDMA_BASE + IDMA_CONF);
    *ptr = 0x1<<10;
    //*ptr = 0x3<<10;
    ptr = (uint32_t *) (IDMA_BASE + IDMA_REPS_2_LOW);
    *ptr = 0x1;
    ptr = (uint32_t *) (IDMA_BASE + IDMA_NEXT_ID_BASE);
    return *ptr;
}

int issue_idma_transaction_stream(uint32_t src_addr, uint32_t dst_addr, uint32_t num_bytes,uint32_t stream){
    volatile uint32_t * ptr;
    ptr = (uint32_t *) (IDMA_BASE + IDMA_SRC_ADDR_LOW);
    *ptr = src_addr;
    ptr = (uint32_t *) (IDMA_BASE + IDMA_DST_ADDR_LOW);
    *ptr = dst_addr;
    ptr = (uint32_t *) (IDMA_BASE + IDMA_LENGTH_LOW);
    *ptr = num_bytes;
    ptr = (uint32_t *) (IDMA_BASE + IDMA_CONF);
    //*ptr = 0x1<<10;
    *ptr = 0x3<<10;
    ptr = (uint32_t *) (IDMA_BASE + IDMA_REPS_2_LOW);
    *ptr = 0x1;
    ptr = (uint32_t *) (IDMA_BASE + IDMA_NEXT_ID(stream));
    return *ptr;
}

// static inline uint32_t idma_issue_1d(uint32_t src, uint32_t dst, uint32_t len)
// {
//     *(volatile uint32_t *)(IDMA_BASE + IDMA_SRC_ADDR_LOW) = src;
//     *(volatile uint32_t *)(IDMA_BASE + IDMA_DST_ADDR_LOW) = dst;
//     *(volatile uint32_t *)(IDMA_BASE + IDMA_LENGTH_LOW)   = len;
//     *(volatile uint32_t *)(IDMA_BASE + IDMA_CONF)         = (0x3u << 10);
//     *(volatile uint32_t *)(IDMA_BASE + IDMA_REPS_2_LOW)   = 1;

//     return     *(volatile uint32_t *)(IDMA_BASE + IDMA_NEXT_ID_BASE);
// }





// void issue_idma_2d_emulated_ext_strided(uint32_t src, uint32_t dst, uint32_t len, uint32_t d_stride, uint32_t reps) {
//     int id;
//     uint32_t id_to_wait;
//     volatile uint32_t * ptr;
//     for (uint32_t i = 0; i < reps; i++) {
//         id = idma_issue_1d(src + len * i,dst + (i * d_stride),len); 

//         if(i > 0){
//           wait_for_idma_eot(id_to_wait);
//         }

//         id_to_wait = id;

//     }
//     wait_for_idma_eot(id_to_wait);
// }






static inline void irq_disable(void) {
  asm volatile ("csrc mstatus, %0" :: "r"(0x8)); // clear MIE bit (bit 3)
}

static inline void irq_enable(void) {
  asm volatile ("csrs mstatus, %0" :: "r"(0x8)); // set MIE bit
}

static inline void plic_drain(void) {
  while (1) {
    uint32_t iid = *PLIC_CLAIM_COMPLETE;
    if (iid == 0) break;
    *PLIC_CLAIM_COMPLETE = iid;
  }
}

static void plic_enable_all(void) {
  // 1) Priorità: ID 0 è riservato, parto da 1
  for (uint32_t id = 1; id < PLIC_MAX_SOURCES; ++id) {
    volatile uint32_t *prio = (volatile uint32_t *)(PLIC_PRIO_BASE + 4u * id);
    *prio = 1;
  }

  // 2) Enable bitmap: 32 sorgenti per word
  for (uint32_t w = 0; w < (PLIC_MAX_SOURCES + 31u) / 32u; ++w) {
    volatile uint32_t *en = (volatile uint32_t *)(PLIC_ENABLE_BASE + 4u * w);
    *en = 0xFFFFFFFFu;
  }
}

#define NUM_TRANSFERS 32

int main(int argc, char **argv) {

  astral_uart_init(50000000, 115200);  //BENASSI : custom silicon_creator/rom/uart.h

  printf("OpenTitan🐯: PLIC set UP...\r\n");

  int volatile * plic_prio, * plic_en;
  int volatile * p_reg;
  uint32_t volatile a = 0;
  uint32_t volatile b = 0;
  
 
  unsigned val = 0xe0000001;        
  asm volatile("csrw mtvec, %0\n" : : "r"(val)); // move irq vector to SRAM base address
   
  unsigned val_1 = 0x00001808;      // Set global interrupt enable in ibex regs
  unsigned val_2 = 0x00000800;      // Set external interrupts

  asm volatile("csrw  mstatus, %0\n" : : "r"(val_1)); 
  asm volatile("csrw  mie, %0\n"     : : "r"(val_2));

  plic_prio  = (int *) 0xC800027C;  // Priority reg
  plic_en    = (int *) 0xC8002010;  // Enable reg

  *plic_prio  = 1;                   // Set mbox interrupt priority to 1
  *plic_en    = 0x80000000;          // Enable interrupt

  uint32_t volatile* ptr;
  int buff,c;
  int err = 0;
  int dbg_val = 0;

  /*====================================================================================================================================
    ========= FROM L2 @0x78000000 TO L3 @0x80000000
  */
  printf("FROM L2 @0x78000000 TO L3 @0x80000000 -- INIT\r\n");
  //Initializing L2 @0x78000000
  ptr = (uint32_t *) L2_BASE;
  for(int i = 0; i < 0x40*NUM_TRANSFERS / 8; i++){
    ptr[i] = i;
    printf("Printing values: %x - %x \r\n", (int *)&ptr[i], (int) ptr[i]);
  }

  //Zero-ing L3
  for(int i = 0; i < 0x40*NUM_TRANSFERS; i++){
    ptr = (uint32_t *) L3_BASE + i;
    *ptr = 0;
    dbg_val = *ptr;
    // printf("Printing values: %x - %x \r\n", (uint32_t *)ptr, ((uint32_t) *ptr));
  }

  uint32_t buff_vec[16];

  uint32_t next_id;
  uint32_t id_to_wait;

  for(int i = 0; i < NUM_TRANSFERS; i++){

    buff_vec[i] = issue_idma_transaction((uint32_t)L2_BASE + 0x40 * i, (uint32_t) L3_BASE + 0x40 * i,(uint32_t)0x40);

    printf("buff[%d] = %d\r\n",i,buff_vec[i]);
  }

  for(int i = 0; i < NUM_TRANSFERS; i++){
    printf("Waiting for %d\r\n",buff_vec[i]);
    wait_for_idma_eot(buff_vec[i]);
  }

ptr = (uint32_t*) L3_BASE;

for(int i = 0; i < 0x40*NUM_TRANSFERS / 8; i++){
    //dbg_val = ptr[i];
    printf("Printing values: %x - %x \r\n", (uint32_t *)&ptr[i], (uint32_t) ptr[i]);

}

  

  printf("FROM L2 @0x78000000 TO L3 @0x80000000 -- END\r\n");
  /*========= FROM L2 @0x78000000 TO L3 @0x80000000END
   *====================================================================================================================================    
  */




  while(1){
      // printf("OpenTitan🐯: Going wfi...\r\n");
      asm volatile("fence rw,rw" ::: "memory");
      asm volatile("wfi" ::: "memory");
      asm volatile("fence rw,rw" ::: "memory");
  }


  return 0;

  
}

#define GEOMETRY_MASK 0x1
#define TYPE_MASK 0x2
#define OPERATION_MASK 0X4


void debug_print_transfer(uint32_t letter0, uint32_t letter1);


void external_irq_handler(void) {


  uint32_t iid = *PLIC_CLAIM_COMPLETE;
  if (iid == 0) {
    // mini_printf("OpenTitan🐯: spurious external IRQ (claim=0)\r\n");
    return;
  }

  // printf("[OpenTitan🐯]: external IRQ (claim=%d)\r\n", iid);
  // if(iid == 159){

  //     memory_transfer_operation_t *cl_task;
  //     int next;
    
  //     mb_write(0x1, MBOX_CAR_INT_RCV_CLR(1));  
  //     mb_write(0x1, MBOX_CAR_INT_SND_CLR(1));

  //     // mb_write(0x1, MBOX_CAR_INT_RCV_CLR(7)); 
  //     // mb_write(0x1, MBOX_CAR_INT_SND_CLR(7));

  //     uint32_t letter0 = 0x0;       //struct addr
  //     uint32_t letter1 = 0x0;   //type transfer

  //     mailbox_read(1, &letter0, &letter1);

  //     //DEBUG:----------------

  //     debug_print_transfer(letter0,letter1);

  //     //----------------------

  //     // printf("Letter 1 = %d\r\n",letter1);

  //     // if(letter1 & GEOMETRY_MASK){
  //     //   printf("Trasferimento 2d!\r\n");
  //     // }
  //     // if(letter1 & TYPE_MASK){
  //     //   printf("Trasferimento pesi\r\n");
  //     // }
  //     // else{
  //     //   printf("Trasferimento attivazioni\r\n");
  //     // }
  //     // if(letter1 & OPERATION_MASK ){
  //     //   printf("Decifratura!\r\n");
  //     // }
  //     // else{
  //     //   printf("Cifratura\r\n");
  //     // }


  //     cl_task = (memory_transfer_operation_t *) letter0;

  //     if(cl_task->src < 0x50000000 ){
  //       cl_task->src += CLUSTER_SPM_BASE_ADDR;
  //     }else if (cl_task->dst < 0x50000000){
  //       cl_task->dst += 0x50000000;
  //     }

      


  //     // printf("letter0 : %x\r\n", letter0);
  //     // printf("cl_task->src : %x\r\n", cl_task->src);
  //     // printf("cl_task->dst : %x\r\n", cl_task->dst);
  //     // printf("cl_task->size : %x\r\n", cl_task->size);
      
      
  //     if(letter1 & GEOMETRY_MASK  != 0){
  //       // printf("cl_task->src_stride : %d\r\n",cl_task->src_stride);
  //       // printf("cl_task->dst_stride : %d\r\n",cl_task->dst_stride);
  //       // printf("cl_task->repetitions : %d\r\n",cl_task->repetitions);
  //       // printf("cl_task->size_1d :  %x\r\n",cl_task->size_1d);
  //       issue_idma_2d_emulated_ext_strided((uint32_t) cl_task->src, 
  //                                     (uint32_t) cl_task->dst, 
  //                                     (uint32_t) cl_task->size_1d, 
  //                                     (uint32_t) cl_task->dst_stride, 
  //                                     (uint32_t) cl_task->repetitions);
  //     }else{
  //       next = issue_idma_transaction((uint32_t) cl_task->src, (uint32_t) cl_task->dst, (uint32_t) cl_task->size);
  //       wait_for_idma_eot(next);
  //     }

  //     //triggering cluster EU
  //     uint32_t value = (uint32_t) 0x1;                                        //Cluster coreSet mask (0x1 = core0)
  //     uint32_t* eu_addr = (uint32_t *) eu_evt_trig_cluster_addr(IDMA_EVENT);  //Computing eu doorbell address
      
  //     //ringing EU
  //     *eu_addr = value;


  //     // mailbox_enable(3);
  //     // mb_write(0x1, MBOX_CAR_INT_SND_EN(3));
  //     // mb_write(0x1, MBOX_CAR_INT_SND_SET(3));
  // }
  
  *PLIC_CLAIM_COMPLETE = iid;
   return;
}


