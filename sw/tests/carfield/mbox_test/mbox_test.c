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

#define PLIC_PRIO_BASE    0xC8000000u
#define PLIC_ENABLE_BASE  0xC8002000u
#define PLIC_CLAIM_COMPLETE ((volatile uint32_t *)0xC8200004)

#define CLUSTER_SPM_BASE_ADDR 0x50000000
#define CLUSTER_SPM_END_ADDR (CLUSTER_SPM_BASE_ADDR + 0x20000)


#define PLIC_MAX_SOURCES  160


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

  
  //writew(0xBAADC0DE, 0x40000280); ---> equivale alla send sotto (scrivi in letter0 della mbox 2 BAADC0DE)
  // mailbox_clear(2);
  // mailbox_enable(2);
  // mailbox_send(2, 0xBAADC0DE, 0);
  // mailbox_read(2, &a, &b);

  //a e b usati per sanity check
  if(a == 0xBAADC0DE && b == 0)
    mini_printf("OpenTitan🐯: sanity check OK on MBOX 2, proceeding...\r\n");
    // mailbox_clear(1);
    // mb_write(0x1, MBOX_CAR_INT_RCV_EN(1));
    // mb_write(0x1, MBOX_CAR_INT_SND_EN(1));
    // mailbox_send(1, 0x00001010, 0);

    
    // mini_printf("OpenTitan🐯: MBOX 1 DUMP...\r\n");
    // mailbox_dump(1);

    // for(int i = 0; i < 10; i++){
    //       //if(i == 1)
    //        // continue;

    //         mailbox_clear(i);
    //         mailbox_enable(i);
    //         //mailbox_send(i,1234,5678);
    //         //mb_write(0x1, MBOX_CAR_INT_SND_EN(i));
    //         //mb_write(0x1, MBOX_CAR_INT_SND_SET(i));
    // }

            // mailbox_send(7,1234,5678);
            // mb_write(0x1, MBOX_CAR_INT_SND_EN(7));
            // mb_write(0x1, MBOX_CAR_INT_SND_SET(7));

  mini_printf("OpenTitan🐯: I'm waiting for Ariane...\r\n");



  while(1) {
    asm volatile("fence rw,rw" ::: "memory");
    asm volatile("wfi" ::: "memory");
    asm volatile("fence rw,rw" ::: "memory");
    mini_printf("OpenTitan🐯: Hello Ariane :) it's time to wake you UP!\r\n");   
    mini_printf("OpenTitan🐯: Ringing on MBOX 7...\r\n");     
    break;
  }

  mailbox_send(7,1234,5678);
  mb_write(0x1, MBOX_CAR_INT_SND_EN(7));
  mb_write(0x1, MBOX_CAR_INT_SND_SET(7));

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
    
      mb_write(0x1, MBOX_CAR_INT_RCV_CLR(1));  
      mb_write(0x1, MBOX_CAR_INT_SND_CLR(1));

      mb_write(0x1, MBOX_CAR_INT_RCV_CLR(7)); 
      mb_write(0x1, MBOX_CAR_INT_SND_CLR(7));


  }
  
   *PLIC_CLAIM_COMPLETE = iid;

  
   return;
}

