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

//#include "utils.h"
#include <stdbool.h>
#include "mbox.h"
#include "printf.h"

#include "hw/top_earlgrey/sw/autogen/top_earlgrey.h"

//#include "sw/device/lib/testing/test_framework/ottf_main.h"
//#include "sw/device/lib/testing/test_framework/check.h"
//#include "sw/device/lib/dif/dif_uart.h"

//#include "sw/device/silicon_creator/rom/uart.h"
//#include "sw/device/silicon_creator/rom/string_lib.h"

//import from AES test
// #include "sw/device/lib/arch/device.h"
// #include "sw/device/lib/base/mmio.h"
// #include "sw/device/lib/base/bitfield.h"
// #include "sw/device/lib/base/memory.h"

//generated with regtool.py
// #include "aes_regs.h"



#define PLIC_PRIO_BASE    0xC8000000u
#define PLIC_ENABLE_BASE  0xC8002000u
#define PLIC_CLAIM_COMPLETE ((volatile uint32_t *)0xC8200004)

#define CLUSTER_SPM_BASE_ADDR ((uint32_t)0x50000000)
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

#define L2_BASE          0x78000000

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

int main(int argc, char **argv) {

  mini_printf("OpenTitan🐯: PLIC set UP...\r\n");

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

  uint32_t vec[100];
  for (int i = 0; i < 100; i++){
    vec[i] = i+1;
  }

  int volatile * ptr;
  int buff,c;
  int err = 0;
  int dbg_val = 0;
  

  //ISSUE: se TCDM non viene prima letta una volta, cioè letti tutti i *ptr e assegnati a una variabile, mini_printf non stampa (*ptr)
  //       iDMA comunque trasferisce correttamente da TCDM a L2 SOC (L2_BASE a 0x78000000)
  //       scritte e trasferite 1024 words - 4KB
  // for(int i = 0; i < 0x2000; i++){
  //   ptr = (int *) TCDM_BASE + i*4;
  //   *ptr = i;
  //   dbg_val = *ptr;
  //   mini_printf("Printing values: %x - %x \r\n", (uint32_t *)ptr, ((int) *ptr));

  // }


  // ptr = (int *) (IDMA_BASE + IDMA_SRC_ADDR_OFFSET);
  // *ptr = TCDM_BASE;
  // ptr = (int *) (IDMA_BASE + IDMA_DST_ADDR_OFFSET);
  // //*ptr = L2_BASE;
  // *ptr = CLUSTER_SPM_BASE_ADDR;
  // ptr = (int *) (IDMA_BASE + IDMA_LENGTH_OFFSET);
  // //------------------------------------------------->> WARNING:
  // *ptr = 0x00002000; //------------------------------>> Da modificare con il numero di bytes che si vogliono trasferire
  // //------------------------------------------------->> (si può anche riesumare issue_dma_transaction - l'unica differenza è uint32_t* / int*)
  // ptr = (int *) (IDMA_BASE + IDMA_CONF);
  // *ptr = 0x3<<10;
  // ptr = (int *) (IDMA_BASE + IDMA_REPS_2);
  // *ptr = 0x00000001;
  // ptr = (int *) (IDMA_BASE + IDMA_NEXT_ID_OFFSET);
  // buff = *ptr;


  //wait_for_idma_eot(buff);

  // for(int i = 0; i<100; i++){
  //   ptr = (int *) L2_BASE + i;

  //   c = *ptr;
  //   if(c!= (i+20))
  //     err++;
  // }

  // if(err!=0){
  //   mini_printf("DMA ERROR\r\n");
  //   ptr = (int *) EOC;
  //   *ptr = 0xFFFFFFFF;
  //   while(1);
  // }
  // else{
   
  //   for(int i = 0; i<100; i++){
  //     ptr = (int *) L2_BASE + i;
  //     mini_printf("[OT] Printing int @L2_BASE + %d: %d\r\n", i, *ptr);
  //   }
  //   return 0;
  // }
  // mini_printf("[OT] Reading from OT...\r\n");
  // for(int i = 0; i<1024; i++){
  //     //ptr = (int *) L2_BASE + i;
  //     ptr = (int *) CLUSTER_SPM_BASE_ADDR + i;
  //     mini_printf("[OT] Printing int @L2_BASE + %x: %x\r\n", i, *ptr);
  // }

  mini_printf("OpenTitan🐯: Going wfi...\r\n");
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

  mini_printf("OpenTitan🐯: external IRQ (claim=%d)\r\n", iid);
  if(iid == 159){
    
      // mb_write(0x1, MBOX_CAR_INT_RCV_CLR(1));  
      // mb_write(0x1, MBOX_CAR_INT_SND_CLR(1));

      // mb_write(0x1, MBOX_CAR_INT_RCV_CLR(7)); 
      // mb_write(0x1, MBOX_CAR_INT_SND_CLR(7));

      uint32_t vec;
      uint32_t size;

      mailbox_read(1,&vec,&size);
      mailbox_clear(1);

      mini_printf("OpenTitan🐯: Vector address = %x, size = %x\r\n",vec,size);

    mini_printf("OpenTitan🐯: Copying vector via DMA...\r\n");
  

      // ISSUE: se TCDM non viene prima letta una volta, cioè letti tutti i *ptr e assegnati a una variabile, mini_printf non stampa (*ptr)
      //   iDMA comunque trasferisce correttamente da TCDM a L2 SOC (L2_BASE a 0x78000000)
      //   scritte e trasferite 1024 words - 4KB

  int volatile *ptr;
  int dbg_val = 0;
  for(int i = 0; i < size / 4; i++){
    ptr = (int *) TCDM_BASE + i*4;
    *ptr = i;
    dbg_val = *ptr;
    // mini_printf("Printing values: %x - %x \r\n", (uint32_t *)ptr, ((int) *ptr));
  }

  //ptr = (int *)TCDM_BASE;
  ptr = (int *) (IDMA_BASE + IDMA_SRC_ADDR_OFFSET);
  *ptr = TCDM_BASE;
  ptr = (int *) (IDMA_BASE + IDMA_DST_ADDR_OFFSET);
  *ptr = (int)(CLUSTER_SPM_BASE_ADDR + vec);
  mini_printf("%d,%d\r\n",vec,CLUSTER_SPM_BASE_ADDR);
  mini_printf("%x\r\n",*ptr);
  ptr = (int *) (IDMA_BASE + IDMA_LENGTH_OFFSET);
  //------------------------------------------------->> WARNING:
  *ptr = 0x400; //------------------------------>> Da modificare con il numero di bytes che si vogliono trasferire
  //------------------------------------------------->> (si può anche riesumare issue_dma_transaction - l'unica differenza è uint32_t* / int*)
  ptr = (int *) (IDMA_BASE + IDMA_CONF);
  *ptr = 0x3<<10;
  ptr = (int *) (IDMA_BASE + IDMA_REPS_2);
  *ptr = 0x00000001;
  ptr = (int *) (IDMA_BASE + IDMA_NEXT_ID_OFFSET);
  int next  = *ptr;

  wait_for_idma_eot(next);

  

    mailbox_enable(3);
    mailbox_send(3,0,0);
    mb_write(0x1, MBOX_CAR_INT_SND_EN(3));
    mb_write(0x1, MBOX_CAR_INT_SND_SET(3));


  }
  
   *PLIC_CLAIM_COMPLETE = iid;

  
   return;
}

