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

#define PLIC_PRIO_BASE    0xC8000000u
#define PLIC_ENABLE_BASE  0xC8002000u
#define PLIC_CLAIM_COMPLETE ((volatile uint32_t *)0xC8200004)

#define CLUSTER_SPM_BASE_ADDR 0x50000000
#define CLUSTER_SPM_END_ADDR (CLUSTER_SPM_BASE_ADDR + 0x20000)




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


#define IDMA_SRC_ADDR_OFFSET         0x000000d8
#define IDMA_DST_ADDR_OFFSET         0x000000d0
#define IDMA_LENGTH_OFFSET           0x000000e0
#define IDMA_NEXT_ID_OFFSET          0x00000044
#define IDMA_DONE_ID_OFFSET          0x00000084
#define IDMA_REPS_2                  0x000000f8
#define IDMA_REPS_3                  0x00000110
//#define IDMA_CONF                    0x00000000
#define EOC                          0xc11c0018

#define L2_BASE          0x78000000
#define L3_BASE          0x80000000


#define IDMA_BASE      0xfef00000
#define TCDM_BASE      0xfff00000
#define PLIC_MAX_SOURCES  160


//iDMA utility functions

void wait_for_idma_eot(int next_id){
    volatile uint32_t *ptr;
    ptr = (uint32_t *) (IDMA_BASE + IDMA_DONE_ID_OFFSET) ;
    while(*ptr!=next_id)
      asm volatile("nop");
}

int issue_idma_transaction(uint32_t src_addr, uint32_t dst_addr, uint32_t num_bytes){
    volatile uint32_t * ptr;
    ptr = (uint32_t *) (IDMA_BASE + IDMA_SRC_ADDR_OFFSET);
    *ptr = src_addr;
    ptr = (uint32_t *) (IDMA_BASE + IDMA_DST_ADDR_OFFSET);
    *ptr = dst_addr;
    ptr = (uint32_t *) (IDMA_BASE + IDMA_LENGTH_OFFSET);
    *ptr = num_bytes;
    ptr = (uint32_t *) (IDMA_BASE + IDMA_CONF);
    *ptr = 0x3<<10;
    ptr = (uint32_t *) (IDMA_BASE + IDMA_REPS_2);
    *ptr = 0x00000001;
    ptr = (uint32_t *) (IDMA_BASE + IDMA_NEXT_ID_OFFSET);



    return *ptr;
}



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




static inline uint32_t idma_issue_1d(uint32_t src, uint32_t dst, uint32_t len)
{
    //printf("src = %x, dst = %x, L2[placeholder] = %x\r\n",src,dst,*((uint32_t *)(src)));
    *(volatile uint32_t *)(IDMA_BASE + IDMA_SRC_ADDR_LOW) = src;
    *(volatile uint32_t *)(IDMA_BASE + IDMA_DST_ADDR_LOW) = dst;
    *(volatile uint32_t *)(IDMA_BASE + IDMA_LENGTH_LOW)   = len;
    *(volatile uint32_t *)(IDMA_BASE + IDMA_CONF)         = (0x1u << 10);
    //*(volatile uint32_t *)(IDMA_BASE + IDMA_CONF)         = 0xE;
    *(volatile uint32_t *)(IDMA_BASE + IDMA_REPS_2_LOW)   = 0;
    *(volatile uint32_t *)(IDMA_BASE + IDMA_REPS_3_LOW)   = 0;
    

    return  *(volatile uint32_t *)(IDMA_BASE + IDMA_NEXT_ID_BASE);
}



void issue_idma_to_tcdm_transaction(uint32_t src, uint32_t dst, uint32_t len){
  uint32_t id;
  uint32_t id_to_wait;

  for(uint32_t i = 0; i < 0; i++){
    id = idma_issue_1d((src + i*4), (dst + i*4), 4);
    wait_for_idma_eot(id);
  }

}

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
    ========= FROM TCDM TO L2 @0x78000000
  */
  printf("FROM TCDM TO L2 @0x78000000 -- INIT\r\n");
  
  
  //Zero-ing L2 @ 0x78000000
  ptr = (uint32_t *) L2_BASE;
  for(int i = 0; i < 2048; i++){
    ptr[i] = 0;
    //printf("Printing values: %x - %x \r\n", (int *)&ptr[i], (int) ptr[i]);
  }
  

  //ISSUE: se TCDM non viene prima letta una volta, cioè letti tutti i *ptr e assegnati a una variabile, printf non stampa (*ptr)
  //       iDMA trasferisce da TCDM a L2 SOC solo 4 byte alla volta (no multi-word burst)
  for(int i = 0; i < 16; i++){
    ptr = (uint32_t *) TCDM_BASE + i;
    *ptr = i;
    dbg_val = *ptr;
    printf("Printing values: %x - %x \r\n", (uint32_t *)ptr, ((uint32_t) *ptr));

  }
    // ptr = (int*) TCDM_BASE;
    // for(int i = 0; i < 4; i++){
    //   ptr[i] = 14-i;
    //   dbg_val = ptr[i];
    //   printf("Printing values: %x - %x \r\n", (int *)&ptr[i], ((int) ptr[i]));

    // }

  ptr = (uint32_t *) (IDMA_BASE + IDMA_SRC_ADDR_OFFSET);
  *ptr = TCDM_BASE;
  ptr = (uint32_t *) (IDMA_BASE + IDMA_DST_ADDR_OFFSET);
  *ptr = L2_BASE;
  ptr = (uint32_t *) (IDMA_BASE + IDMA_LENGTH_OFFSET);
  //------------------------------------------------->> WARNING:
  *ptr = 0x00000040; //------------------------------>> Da modificare con il numero di bytes che si vogliono trasferire (16 words = 0x40 bytes)
  //------------------------------------------------->> (si può anche riesumare issue_dma_transaction)
  ptr = (uint32_t *) (IDMA_BASE + IDMA_CONF);
  *ptr = 0x3<<10;
  ptr = (uint32_t *) (IDMA_BASE + IDMA_REPS_2);
  *ptr = 0x00000001;
  ptr = (uint32_t *) (IDMA_BASE + IDMA_NEXT_ID_OFFSET);
  buff = *ptr;


  wait_for_idma_eot(buff);
  ptr = (uint32_t*) L2_BASE;
  for(int i = 0; i < 16; i++){
    //dbg_val = ptr[i];
    printf("Printing values: %x - %x \r\n", (uint32_t *)&ptr[i], (uint32_t) ptr[i]);

  }

  printf("FROM TCDM TO L2 @0x78000000 -- END\r\n");

  /*========= FROM TCDM TO L2 @0x78000000 END
   *====================================================================================================================================    
  */


  /*====================================================================================================================================
    ========= FROM L2 @0x78000000 TO TCDM 
  */


  printf("FROM L2 @0x78000000 TO TCDM-- INIT\r\n");
  //Initializing L2 @ 0x78000000
  ptr = (uint32_t *) L2_BASE;
  for(int i = 0; i < 16; i++){
    if(i == 0){
      ptr[i] = 0xf;
    }
    else{
          ptr[i] = 0;

    }
    printf("Printing values: %x - %x \r\n", (int *)&ptr[i], (int) ptr[i]);
  }

  // Zero-ing TCDM
  for(int i = 0; i < 16; i++){
   *(volatile uint32_t *)TCDM_BASE = 0;
    printf("Printing values: %x - %x \r\n", ((uint32_t *)TCDM_BASE) + i, *((uint32_t *)TCDM_BASE) + i);
    asm volatile("fence rw,rw":::);

  }

  //   for(int i = 0; i < 16; i++){
  //   *(volatile uint32_t *)TCDM_BASE = 1;
  //       asm volatile("fence rw,rw":::);

  //   //dbg_val = *ptr;
  //   //printf("Printing values: %x - %x \r\n", (uint32_t *)ptr, ((uint32_t) *ptr));

  // }

  // for(int i = 0 ; i < 16; i ++){
  //   *(volatile uint32_t *)L2_BASE =i;
  // }

  //issue_idma_to_tcdm_transaction((uint32_t) L2_BASE,(uint32_t)TCDM_BASE,16*4);
  idma_issue_1d((uint32_t) L2_BASE,(uint32_t)TCDM_BASE,4);

  ptr = (uint32_t *) L2_BASE;
  for(int i = 0; i < 16; i++){
    ptr[i] = 0;
  }


  for(int i = 0; i< 16; i++){
      printf("Printing values set by iDMA n TCDM: %x - %x \r\n", ((uint32_t *)TCDM_BASE) + i , *((uint32_t *)TCDM_BASE) + i);
  }

  // issue_idma_to_tcdm_transaction((uint32_t)TCDM_BASE,(uint32_t) L2_BASE,16*4);
  idma_issue_1d((uint32_t)TCDM_BASE,(uint32_t) L2_BASE,4);

   for(int i = 0; i< 16; i++){
      printf("Printing values set by iDMA in L2: %x - %x \r\n", ((uint32_t *)L2_BASE) + i , *((uint32_t *)L2_BASE) + i);
  }



  asm volatile("wfi");

  // for(int i = 0; i < 4; i++){

  // ptr = (uint32_t *) (IDMA_BASE + IDMA_SRC_ADDR_OFFSET);
  // *ptr = L2_BASE + i*4;
  // ptr = (uint32_t *) (IDMA_BASE + IDMA_DST_ADDR_OFFSET);
  // *ptr = TCDM_BASE + i*4;
  // ptr = (uint32_t *) (IDMA_BASE + IDMA_LENGTH_OFFSET);
  // //------------------------------------------------->> WARNING:
  // *ptr = 0x00000001; //------------------------------>> Da modificare con il numero di bytes che si vogliono trasferire (16 words = 0x40 bytes)
  // //------------------------------------------------->> (si può anche riesumare issue_dma_transaction)
  // ptr = (uint32_t *) (IDMA_BASE + IDMA_CONF);
  // *ptr = 0x3<<10;
  // ptr = (uint32_t *) (IDMA_BASE + IDMA_REPS_2);
  // *ptr = 0x00000001;
  // ptr = (uint32_t *) (IDMA_BASE + IDMA_NEXT_ID_OFFSET);
  // buff = *ptr;
  // wait_for_idma_eot(buff);
  //   }


  issue_idma_to_tcdm_transaction(L2_BASE,TCDM_BASE,40);
  ptr = (uint32_t*) TCDM_BASE;
  for(int i = 0; i < 16; i++){
    dbg_val = ptr[i];
    printf("Printing values: %x - %x \r\n", (uint32_t *)&ptr[i], (uint32_t) ptr[i]);

  }

  ptr = (uint32_t *) L2_BASE;
  for(int i = 0; i < 16; i++){
    dbg_val = ptr[i];
    printf("Printing values: %x - %x \r\n", (uint32_t *)&ptr[i], (uint32_t) ptr[i]);

  }



  asm volatile("wfi");

  printf("FROM L2 @0x78000000 TO TCDM -- END\r\n");
  /*========= FROM L2 @0x78000000 TO TCDM END
   *====================================================================================================================================    
  */


  /*====================================================================================================================================
    ========= FROM L2 @0x78000000 TO CLUSTER 
  */
  printf("FROM L2 @0x78000000 TO CLUSTER -- INIT\r\n");
  //Initializing L2 @ 0x78000000
  ptr = (uint32_t *) L2_BASE;
  for(int i = 0; i < 2048; i++){
    ptr[i] = i + 20;
    //printf("Printing values: %x - %x \r\n", (int *)&ptr[i], (int) ptr[i]);
  }

  //Zero-ing SPM
  // for(int i = 0; i < 16; i++){
  //   ptr = (uint32_t *) CLUSTER_SPM_BASE_ADDR + i;
  //   *ptr = i;
  //   dbg_val = *ptr;
  //   printf("Printing values: %x - %x \r\n", (uint32_t *)ptr, ((uint32_t) *ptr));

  // }


  ptr = (uint32_t *) (IDMA_BASE + IDMA_SRC_ADDR_OFFSET);
  *ptr = L2_BASE;
  ptr = (uint32_t *) (IDMA_BASE + IDMA_DST_ADDR_OFFSET);
  *ptr = CLUSTER_SPM_BASE_ADDR;
  ptr = (uint32_t *) (IDMA_BASE + IDMA_LENGTH_OFFSET);
  //------------------------------------------------->> WARNING:
  *ptr = 0x00000040; //------------------------------>> Da modificare con il numero di bytes che si vogliono trasferire (16 words = 0x40 bytes)
  //------------------------------------------------->> (si può anche riesumare issue_dma_transaction)
  ptr = (uint32_t *) (IDMA_BASE + IDMA_CONF);
  *ptr = 0x3<<10;
  ptr = (uint32_t *) (IDMA_BASE + IDMA_REPS_2);
  *ptr = 0x00000001;
  ptr = (uint32_t *) (IDMA_BASE + IDMA_NEXT_ID_OFFSET);
  buff = *ptr;

  wait_for_idma_eot(buff);
  // ptr = (uint32_t*) CLUSTER_SPM_BASE_ADDR;
  // for(int i = 0; i < 8; i++){
  //   //dbg_val = ptr[i];
  //   printf("Printing values: %x - %x \r\n", (uint32_t *)&ptr[i], (uint32_t) ptr[i]);

  // }
  printf("FROM L2 @0x78000000 TO CLUSTER -- END\r\n");
  /*========= FROM L2 @0x78000000 TO CLUSTER END
   *====================================================================================================================================    
  */

  /*====================================================================================================================================
    ========= FROM CLUSTER TO L2 @0x78000000 
  */
  printf("FROM CLUSTER TO L2 @0x78000000 -- INIT\r\n");
  //Initializing SPM @ 0x50000000
  // ptr = (uint32_t *) CLUSTER_SPM_BASE_ADDR;
  // for(int i = 0; i < 2048; i++){
  //   ptr[i] = i + 35;
  //   //printf("Printing values: %x - %x \r\n", (int *)&ptr[i], (int) ptr[i]);
  // }

  //Zero-ing L2
  for(int i = 0; i < 16; i++){
    ptr = (uint32_t *) L2_BASE + i;
    *ptr = 0;
    dbg_val = *ptr;
    printf("Printing values: %x - %x \r\n", (uint32_t *)ptr, ((uint32_t) *ptr));

  }


  ptr = (uint32_t *) (IDMA_BASE + IDMA_SRC_ADDR_OFFSET);
  *ptr = CLUSTER_SPM_BASE_ADDR;
  ptr = (uint32_t *) (IDMA_BASE + IDMA_DST_ADDR_OFFSET);
  *ptr = L2_BASE;
  ptr = (uint32_t *) (IDMA_BASE + IDMA_LENGTH_OFFSET);
  //------------------------------------------------->> WARNING:
  *ptr = 0x00000040; //------------------------------>> Da modificare con il numero di bytes che si vogliono trasferire (16 words = 0x40 bytes)
  //------------------------------------------------->> (si può anche riesumare issue_dma_transaction)
  ptr = (uint32_t *) (IDMA_BASE + IDMA_CONF);
  *ptr = 0x3<<10;
  ptr = (uint32_t *) (IDMA_BASE + IDMA_REPS_2);
  *ptr = 0x00000001;
  ptr = (uint32_t *) (IDMA_BASE + IDMA_NEXT_ID_OFFSET);
  buff = *ptr;

  wait_for_idma_eot(buff);
  ptr = (uint32_t*) L2_BASE;
  for(int i = 0; i < 16; i++){
    //dbg_val = ptr[i];
    printf("Printing values: %x - %x \r\n", (uint32_t *)&ptr[i], (uint32_t) ptr[i]);

  }
  printf("FROM CLUSTER TO L2 @0x78000000 -- END\r\n");
  /*========= FROM CLUSTER TO L2 @0x78000000 END
   *====================================================================================================================================    
  */

    /*====================================================================================================================================
    ========= FROM L2 @0x78000000 TO L3 @0x80000000
  */
  printf("FROM L2 @0x78000000 TO L3 @0x80000000 -- INIT\r\n");
  //Initializing L2 @0x78000000
  ptr = (uint32_t *) L2_BASE;
  for(int i = 0; i < 2048; i++){
    ptr[i] = i + 35;
    //printf("Printing values: %x - %x \r\n", (int *)&ptr[i], (int) ptr[i]);
  }

  //Zero-ing L3
  for(int i = 0; i < 16; i++){
    ptr = (uint32_t *) L3_BASE + i;
    *ptr = 0;
    dbg_val = *ptr;
    printf("Printing values: %x - %x \r\n", (uint32_t *)ptr, ((uint32_t) *ptr));

  }


  ptr = (uint32_t *) (IDMA_BASE + IDMA_SRC_ADDR_OFFSET);
  *ptr = L2_BASE;
  ptr = (uint32_t *) (IDMA_BASE + IDMA_DST_ADDR_OFFSET);
  *ptr = L3_BASE;
  ptr = (uint32_t *) (IDMA_BASE + IDMA_LENGTH_OFFSET);
  //------------------------------------------------->> WARNING:
  *ptr = 0x00000040; //------------------------------>> Da modificare con il numero di bytes che si vogliono trasferire (16 words = 0x40 bytes)
  //------------------------------------------------->> (si può anche riesumare issue_dma_transaction)
  ptr = (uint32_t *) (IDMA_BASE + IDMA_CONF);
  *ptr = 0x3<<10;
  ptr = (uint32_t *) (IDMA_BASE + IDMA_REPS_2);
  *ptr = 0x00000001;
  ptr = (uint32_t *) (IDMA_BASE + IDMA_NEXT_ID_OFFSET);
  buff = *ptr;

  wait_for_idma_eot(buff);
  ptr = (uint32_t*) L3_BASE;
  for(int i = 0; i < 16; i++){
    //dbg_val = ptr[i];
    printf("Printing values: %x - %x \r\n", (uint32_t *)&ptr[i], (uint32_t) ptr[i]);

  }
  printf("FROM L2 @0x78000000 TO L3 @0x80000000 -- END\r\n");
  /*========= FROM L2 @0x78000000 TO L3 @0x80000000END
   *====================================================================================================================================    
  */

  /*====================================================================================================================================
    ========= FROM L3 @0x80000000 TO L2 @0x78000000
  */
  printf("FROM L3 @0x80000000 TO L2 @0x78000000 -- INIT\r\n");
  //Initializing L2 @0x78000000
  ptr = (uint32_t *) L3_BASE;
  for(int i = 0; i < 2048; i++){
    ptr[i] = i + 89;
    //printf("Printing values: %x - %x \r\n", (int *)&ptr[i], (int) ptr[i]);
  }

  //Zero-ing L3
  for(int i = 0; i < 16; i++){
    ptr = (uint32_t *) L2_BASE + i;
    *ptr = 0;
    dbg_val = *ptr;
    printf("Printing values: %x - %x \r\n", (uint32_t *)ptr, ((uint32_t) *ptr));

  }


  ptr = (uint32_t *) (IDMA_BASE + IDMA_SRC_ADDR_OFFSET);
  *ptr = L3_BASE;
  ptr = (uint32_t *) (IDMA_BASE + IDMA_DST_ADDR_OFFSET);
  *ptr = L2_BASE;
  ptr = (uint32_t *) (IDMA_BASE + IDMA_LENGTH_OFFSET);
  //------------------------------------------------->> WARNING:
  *ptr = 0x00000040; //------------------------------>> Da modificare con il numero di bytes che si vogliono trasferire (16 words = 0x40 bytes)
  //------------------------------------------------->> (si può anche riesumare issue_dma_transaction)
  ptr = (uint32_t *) (IDMA_BASE + IDMA_CONF);
  *ptr = 0x3<<10;
  ptr = (uint32_t *) (IDMA_BASE + IDMA_REPS_2);
  *ptr = 0x00000001;
  ptr = (uint32_t *) (IDMA_BASE + IDMA_NEXT_ID_OFFSET);
  buff = *ptr;

  wait_for_idma_eot(buff);
  ptr = (uint32_t*) L2_BASE;
  for(int i = 0; i < 16; i++){
    //dbg_val = ptr[i];
    printf("Printing values: %x - %x \r\n", (uint32_t *)&ptr[i], (uint32_t) ptr[i]);

  }
  printf("FROM L3 @0x80000000 TO L2 @0x78000000 -- END\r\n");
  /*========= FROM CLUSTER TO L2 @0x78000000 END
   *====================================================================================================================================    
  */

  printf("OpenTitan🐯: Going wfi...\r\n");
  asm volatile("fence rw,rw" ::: "memory");
  asm volatile("wfi" ::: "memory");
  asm volatile("fence rw,rw" ::: "memory");

  return 0;

  
}


void external_irq_handler(void) {


  uint32_t iid = *PLIC_CLAIM_COMPLETE;
  if (iid == 0) {
    // mini_printf("OpenTitan🐯: spurious external IRQ (claim=0)\r\n");
    return;
  }

  printf("OpenTitan🐯: external IRQ (claim=%d)\r\n", iid);
  if(iid == 159){
    
      mb_write(0x1, MBOX_CAR_INT_RCV_CLR(1));  
      mb_write(0x1, MBOX_CAR_INT_SND_CLR(1));

      mb_write(0x1, MBOX_CAR_INT_RCV_CLR(7)); 
      mb_write(0x1, MBOX_CAR_INT_SND_CLR(7));

      uint32_t letter0 = 0x0;
      uint32_t letter1 = 0x0;

      mailbox_read(1, &letter0, &letter1);

      int volatile *ptr;
      int buff, dbg_val;

        ptr = (int*) TCDM_BASE;
        // for(int i = 0; i < 4; i++){
        //   ptr[i] = 14-i;
        //   dbg_val = ptr[i];
        //   printf("Printing values: %x - %x \r\n", (int *)&ptr[i], ((int) ptr[i]));

        // }
        *ptr = 14;

      
        for(int i = 0; i < 4; i++){      
          ptr = (int *) (IDMA_BASE + IDMA_SRC_ADDR_OFFSET);
          *ptr = TCDM_BASE;
          ptr = (int *) (IDMA_BASE + IDMA_DST_ADDR_OFFSET);
          *ptr = (int) (CLUSTER_SPM_BASE_ADDR + letter0 + 4*i) ;
          ptr = (int *) (IDMA_BASE + IDMA_LENGTH_OFFSET);
          //------------------------------------------------->> WARNING:
          *ptr = 0x00000004; //------------------------------>> Da modificare con il numero di bytes che si vogliono trasferire
          //------------------------------------------------->> (si può anche riesumare issue_dma_transaction - l'unica differenza è uint32_t* / int*)
          ptr = (int *) (IDMA_BASE + IDMA_CONF);
          *ptr = 0x3<<10;
          ptr = (int *) (IDMA_BASE + IDMA_REPS_2);
          *ptr = 0x00000001;
          ptr = (int *) (IDMA_BASE + IDMA_NEXT_ID_OFFSET);
          buff = *ptr;
      
          wait_for_idma_eot(buff);

          ptr = (int*) TCDM_BASE;
          *ptr = 13-i;

        }

        mailbox_enable(3);
        mb_write(0x1, MBOX_CAR_INT_SND_EN(3));
        mb_write(0x1, MBOX_CAR_INT_SND_SET(3));
  }
  
  *PLIC_CLAIM_COMPLETE = iid;
   return;
}

