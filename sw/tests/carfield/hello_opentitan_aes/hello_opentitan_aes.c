// Copyright lowRISC contributors.
// Licensed under the Apache License, Version 2.0, see LICENSE for details.
// SPDX-License-Identifier: Apache-2.0

#include <stdint.h>

#include "hw/top_earlgrey/sw/autogen/top_earlgrey.h"

//#include "sw/device/lib/testing/test_framework/ottf_main.h"
//#include "sw/device/lib/testing/test_framework/check.h"
//#include "sw/device/lib/dif/dif_uart.h"

#include "sw/device/silicon_creator/rom/uart.h"
#include "sw/device/silicon_creator/rom/string_lib.h"


//import from AES test
#include "sw/device/lib/arch/device.h"
#include "sw/device/lib/base/mmio.h"
#include "sw/device/lib/base/bitfield.h"
#include "sw/device/lib/base/memory.h"

//generated with regtool.py
#include "aes_regs.h"

#include "mbox.h"

#define PLIC_CLAIM_COMPLETE ((volatile uint32_t *)0xC8200004)

#define IDMA_BASE      0xfef00000
#define TCDM_BASE      0xfff00000
//#define L2_BASE        0x1C000000
#define L2_BASE        0x78000000
//#define L3_BASE        0x80000000
#define CL_L1_BASE     0x50000000
#define CL_L1_SIZE     0x20000

//#define SIZE           0x1000 //4KiB

#define SIZE           128
#define OFFSET         32

#define IDMA_SRC_ADDR_OFFSET         0x000000d8
#define IDMA_DST_ADDR_OFFSET         0x000000d0
#define IDMA_LENGTH_OFFSET           0x000000e0
#define IDMA_NEXT_ID_OFFSET          0x00000044
#define IDMA_DONE_ID_OFFSET          0x00000084
#define IDMA_REPS_2                  0x000000f8
#define IDMA_REPS_3                  0x00000110
#define IDMA_CONF                    0x00000000
#define EOC                          0xc11c0018

//### AES CTR ###

static const uint32_t AesKey[8] = {
    0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
    0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF
};

static const uint32_t AesIv[4] = {
    0x00000000, 0x00000000,
    0x00000000, 0x00000000
};

//AES utils

uint32_t _aes_get_keyreg(uint32_t idx){
    uint32_t reg_offset[8*2] = {
        AES_KEY_SHARE0_0_REG_OFFSET,
        AES_KEY_SHARE0_1_REG_OFFSET,
        AES_KEY_SHARE0_2_REG_OFFSET,
        AES_KEY_SHARE0_3_REG_OFFSET,
        AES_KEY_SHARE0_4_REG_OFFSET,
        AES_KEY_SHARE0_5_REG_OFFSET,
        AES_KEY_SHARE0_6_REG_OFFSET,
        AES_KEY_SHARE0_7_REG_OFFSET,
        AES_KEY_SHARE1_0_REG_OFFSET,
        AES_KEY_SHARE1_1_REG_OFFSET,
        AES_KEY_SHARE1_2_REG_OFFSET,
        AES_KEY_SHARE1_3_REG_OFFSET,
        AES_KEY_SHARE1_4_REG_OFFSET,
        AES_KEY_SHARE1_5_REG_OFFSET,
        AES_KEY_SHARE1_6_REG_OFFSET,
        AES_KEY_SHARE1_7_REG_OFFSET
    };
    return reg_offset[idx];
}

uint32_t _aes_get_ivreg(uint32_t idx){
    uint32_t reg_offset[4] = {
        AES_IV_0_REG_OFFSET,
        AES_IV_1_REG_OFFSET,
        AES_IV_2_REG_OFFSET,
        AES_IV_3_REG_OFFSET
    };
    return reg_offset[idx];
}

uint32_t _aes_get_datainreg(uint32_t idx){
    uint32_t reg_offset[4] = {
        AES_DATA_IN_0_REG_OFFSET,
        AES_DATA_IN_1_REG_OFFSET,
        AES_DATA_IN_2_REG_OFFSET,
        AES_DATA_IN_3_REG_OFFSET
    };
    return reg_offset[idx];
}

void utils_entropy_init(void) {

  int volatile * edn_enable, * csrng_enable, * entropy_src_enable;

  entropy_src_enable = (int *) 0xc1160024;
  *entropy_src_enable = 0x00909099;

  entropy_src_enable = (int *) 0xc1160020;
  *entropy_src_enable = 0x00000006;

  csrng_enable = (int *) 0xc1150014;
  *csrng_enable = 0x00000666;

  edn_enable = (int *) 0xc1170014;
  *edn_enable = 0x00009966;

}

//iDMA utility functions

void wait_for_idma_eot(int next_id){
    volatile uint32_t *ptr;
    ptr = (uint32_t *) (IDMA_BASE + IDMA_DONE_ID_OFFSET) ;
    while(*ptr!=next_id)
      asm volatile("nop");
}

// int issue_idma_transaction(uint32_t src_addr, uint32_t dst_addr, uint32_t num_bytes){
//     int volatile* ptr;
//     ptr = (int *) (IDMA_BASE + IDMA_SRC_ADDR_OFFSET);
//     *ptr = src_addr;
//     ptr = (int *) (IDMA_BASE + IDMA_DST_ADDR_OFFSET);
//     *ptr = dst_addr;
//     ptr = (int *) (IDMA_BASE + IDMA_LENGTH_OFFSET);
//     *ptr = num_bytes;
//     ptr = (int *) (IDMA_BASE + IDMA_CONF);
//     *ptr = 0x3<<10;
//     ptr = (int *) (IDMA_BASE + IDMA_REPS_2);
//     *ptr = 0x00000001;
//     ptr = (int *) (IDMA_BASE + IDMA_NEXT_ID_OFFSET);
//     return *ptr;
// }

int issue_idma_transaction(int src, int dest, int bytes){

  int volatile * ptr;
  int buff;
  ptr = (int *) (IDMA_BASE + IDMA_SRC_ADDR_OFFSET);
  *ptr = src;
  ptr = (int *) (IDMA_BASE + IDMA_DST_ADDR_OFFSET);
  //*ptr = L2_BASE;
  *ptr = dest;
  ptr = (int *) (IDMA_BASE + IDMA_LENGTH_OFFSET);
  //------------------------------------------------->> WARNING:
  *ptr = bytes; //------------------------------>> Da modificare con il numero di bytes che si vogliono trasferire
  //------------------------------------------------->> (si può anche riesumare issue_dma_transaction - l'unica differenza è uint32_t* / int*)
  ptr = (int *) (IDMA_BASE + IDMA_CONF);
  *ptr = 0x3<<10;
  ptr = (int *) (IDMA_BASE + IDMA_REPS_2);
  *ptr = 0x00000001;
  ptr = (int *) (IDMA_BASE + IDMA_NEXT_ID_OFFSET);
  buff = *ptr;

  return buff;
}


void mem_init(uint32_t base, uint32_t size, bool mod) {
    int* ptr = (int*) base;
    size_t num_words = size / sizeof(int);
    for (size_t i = 0; i < num_words; ++i) {
        ptr[i] = mod ? i : 0;
    }
}

bool compare_mem(uint32_t b1, uint32_t b2, uint32_t size) {
  uint32_t* ptr1 = (uint32_t*) b1;
  uint32_t* ptr2 = (uint32_t*) b2;
  int err=0;
  for (uint32_t i = 0; i < size/4; ++i) {
    if(ptr1[i] != ptr2[i]){
      err++;
    }
  }
  return err;
}

bool dma_test(uint32_t b1, uint32_t b2, uint32_t size) {
  int next_id;
  mem_init(b1, size, 1);
  mem_init(b2, size, 0);
  next_id = issue_idma_transaction(b1, b2, size);
  wait_for_idma_eot(next_id);
  return compare_mem(b1, b2, size);
}


//Utility functions

void printf_mem(uint32_t b1, uint32_t size) {
  uint32_t* ptr1 = (uint32_t*) b1;
  for (uint32_t i = 0; i < size/4; ++i) {
    printf("%d - %x: %x\r\n", i, &(ptr1[i]), ptr1[i]);
   }
}

bool addr_test(uint32_t b1, uint32_t size) {
  int next_id;
  printf(" --- init memory ---\r\n");
  mem_init(b1, size, 1);
  printf(" --- print memory content ---\r\n");
  printf_mem(b1, size);
  return 0;
}


/*
* iDMA transfer function (AES CTR algorithm)
*   16-byte DMA transfer with support for AES encryption and decryption
*   - flag:
*           0: from plaintext to ciphertext
*           1: from ciphertext to plaintext
*/

int idma_transfer_aes(uint8_t flag, uint32_t src, uint32_t dst, uint32_t* aes_iv) {

  mmio_region_t aes;
  uint32_t reg;

  uint32_t* tcdm = (uint32_t*) TCDM_BASE;



  printf("idma_transfer_aes START\r\n");

  aes = mmio_region_from_addr(TOP_EARLGREY_AES_BASE_ADDR);

  // Reset the IP
  while(!mmio_region_get_bit32(aes, AES_STATUS_REG_OFFSET, AES_STATUS_IDLE_BIT)); //ATTENDE CHE L'ACCELERATORE AES SIA IDLE
  reg = bitfield_bit32_write(0, \
    AES_CTRL_SHADOWED_MANUAL_OPERATION_BIT, true);
  mmio_region_write32(aes, \
    AES_CTRL_SHADOWED_REG_OFFSET, reg);
  mmio_region_write32(aes, \
    AES_CTRL_SHADOWED_REG_OFFSET, reg);
  reg = bitfield_bit32_write(0, \
    AES_TRIGGER_KEY_IV_DATA_IN_CLEAR_BIT, true);
  reg = bitfield_bit32_write(reg, \
    AES_TRIGGER_DATA_OUT_CLEAR_BIT, true);
  mmio_region_write32(aes, \
    AES_TRIGGER_REG_OFFSET, reg);
  while (!mmio_region_get_bit32(aes, \
    AES_STATUS_REG_OFFSET, AES_STATUS_IDLE_BIT));
  reg = bitfield_field32_write(0, \
    AES_CTRL_SHADOWED_OPERATION_FIELD, \
    AES_CTRL_SHADOWED_OPERATION_MASK);
  reg = bitfield_field32_write(reg, \
    AES_CTRL_SHADOWED_MODE_FIELD, \
    AES_CTRL_SHADOWED_MODE_VALUE_AES_NONE);
  reg = bitfield_field32_write(reg, \
    AES_CTRL_SHADOWED_KEY_LEN_FIELD, \
    AES_CTRL_SHADOWED_KEY_LEN_MASK);
  mmio_region_write32(aes, \
    AES_CTRL_SHADOWED_REG_OFFSET, reg);
  mmio_region_write32(aes, \
    AES_CTRL_SHADOWED_REG_OFFSET, reg);

    // Initialize AES IP configurations
  while(!mmio_region_get_bit32(aes, AES_STATUS_REG_OFFSET, AES_STATUS_IDLE_BIT));
  reg = bitfield_field32_write(0, \
      AES_CTRL_SHADOWED_OPERATION_FIELD, \
      AES_CTRL_SHADOWED_OPERATION_VALUE_AES_ENC);
  reg = bitfield_field32_write(reg, \
    AES_CTRL_SHADOWED_MODE_FIELD, \
    AES_CTRL_SHADOWED_MODE_VALUE_AES_CTR); //CBC al posto di CTR
  reg = bitfield_field32_write(reg, \
    AES_CTRL_SHADOWED_KEY_LEN_FIELD, \
    AES_CTRL_SHADOWED_KEY_LEN_VALUE_AES_256);
  reg = bitfield_field32_write(reg, \
    AES_CTRL_SHADOWED_PRNG_RESEED_RATE_FIELD, \
    AES_CTRL_SHADOWED_PRNG_RESEED_RATE_VALUE_PER_64);
  reg = bitfield_bit32_write(reg, \
    AES_CTRL_SHADOWED_MANUAL_OPERATION_BIT, false);
  reg = bitfield_bit32_write(reg, \
    AES_CTRL_SHADOWED_SIDELOAD_BIT, false);
  mmio_region_write32(aes, \
    AES_CTRL_SHADOWED_REG_OFFSET, reg);
  mmio_region_write32(aes, \
    AES_CTRL_SHADOWED_REG_OFFSET, reg);

  // Initialize AES IP auxiliary configurations
  reg = bitfield_bit32_write(0, \
    AES_CTRL_AUX_SHADOWED_KEY_TOUCH_FORCES_RESEED_BIT, false);
  reg = bitfield_bit32_write(reg, \
    AES_CTRL_AUX_SHADOWED_FORCE_MASKS_BIT, false);
  mmio_region_write32(aes, \
    AES_CTRL_AUX_SHADOWED_REG_OFFSET, reg);
  mmio_region_write32(aes, \
    AES_CTRL_AUX_SHADOWED_REG_OFFSET, reg);
  mmio_region_write32(aes, \
    AES_CTRL_AUX_REGWEN_REG_OFFSET, true);


  // Initialize key shares correctly
  for (size_t i = 0; i < 8; i++) {
    mmio_region_write32(aes,
        _aes_get_keyreg(i),
        AesKey[i]);          // SHARE0 = FF
    mmio_region_write32(aes,
        _aes_get_keyreg(i + 8),
        0x00000000);         // SHARE1 = 0
  }

  reg = mmio_region_read32(aes, \
    AES_CTRL_SHADOWED_REG_OFFSET);
  reg = bitfield_field32_read(reg, AES_CTRL_SHADOWED_MODE_FIELD);
  if (reg != AES_CTRL_SHADOWED_MODE_VALUE_AES_ECB) {
      while(!mmio_region_get_bit32(aes, \
        AES_STATUS_REG_OFFSET, AES_STATUS_IDLE_BIT));
      for (size_t i=0; i<4; i++) {
          mmio_region_write32(aes, \
            _aes_get_ivreg(i), \
            aes_iv[i]);
      }
  }


  uint32_t dbg_val = 0x0;

  switch (flag){
    case 0:
      printf("[ENCRYPTION MODE] acquiring plaintext...\r\n");

      int next = issue_idma_transaction((int) src, (int) TCDM_BASE, 16);
      wait_for_idma_eot(next);

      for (size_t i=0; i<4; i++) {
        printf("PLAINTEXT[%d]: %X \r\n", i, tcdm[i]);
        mmio_region_write32(aes, _aes_get_datainreg(i), tcdm[i]);
      }

      while(!mmio_region_get_bit32(aes, AES_STATUS_REG_OFFSET, AES_STATUS_OUTPUT_VALID_BIT));
      printf("[ENCRYPTION MODE] plaintext encrypted!\r\n");

      // for (size_t i = 0; i < 4; i++) {
      //   tcdm[i+4] = mmio_region_read32(aes, AES_DATA_OUT_0_REG_OFFSET + i*4);
      //   printf("CIPHERTEXT[%d] @%x: %x \r\n", i, &tcdm[i+4], tcdm[i+4]);
      // }

      // i = 0
      tcdm[0 + 4] = mmio_region_read32(aes, AES_DATA_OUT_0_REG_OFFSET + 0 * 4);
      printf("CIPHERTEXT[%d] @%x: %x \r\n", 0, &tcdm[0 + 4], tcdm[0 + 4]);

      // i = 1
      tcdm[1 + 4] = mmio_region_read32(aes, AES_DATA_OUT_0_REG_OFFSET + 1 * 4);
      printf("CIPHERTEXT[%d] @%x: %x \r\n", 1, &tcdm[1 + 4], tcdm[1 + 4]);

      // i = 2
      tcdm[2 + 4] = mmio_region_read32(aes, AES_DATA_OUT_0_REG_OFFSET + 2 * 4);
      printf("CIPHERTEXT[%d] @%x: %x \r\n", 2, &tcdm[2 + 4], tcdm[2 + 4]);

      // i = 3
      tcdm[3 + 4] = mmio_region_read32(aes, AES_DATA_OUT_0_REG_OFFSET + 3 * 4);
      printf("CIPHERTEXT[%d] @%x: %x \r\n", 3, &tcdm[3 + 4], tcdm[3 + 4]);

      asm volatile("fence rw, rw" ::: "memory");
      printf("FROM %x to DESTINATION: %x\r\n", &tcdm[4],dst);
      int next2 = issue_idma_transaction((int) &tcdm[4], (int) dst, 16);
      wait_for_idma_eot(next2);

      // uint32_t* pointl2 = (uint32_t *) (dst);
      // for (size_t i = 0; i < 4; i++) {
      //   printf("CIPHERTEXT[%d] @%x: %x \r\n", i, &pointl2[i], pointl2[i]);
      // }

      printf("[ENCRYPTION MODE] plaintext encrypted - DMA transfer done!\r\n");
      return 0;

    case 1:
      printf("[DECRYPTION MODE] acquiring ciphertext...\r\n");
      return 0;
    default:
      break;
  }

  return 1;



}


int main(int argc, char **argv) {

  utils_entropy_init();

  astral_uart_init(50000000, 115200);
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

  //TODO:
  //1 - cifrare plaintext in L3
  //2 - pescare ciphertext in L3 da dare in pasto a acceleratore (con DMA)
  //    (dichiaro variabile ciphertext da valorizzare con trasferimento DMA)
  //3 - decrypt del ciphertext
  //4 - trasferimento del plaintext in L2 con DMA

  //1 - pescare plaintext in L2 da dare in pasto a acceleratore (con DMA)
  //    (dichiaro variabile plaintext da valorizzare con trasferimento DMA)
  //2 - encrypt del plaintext
  //3 - trasferimento del ciphertext in L3

  uint32_t volatile* l2 = (uint32_t *) L2_BASE;
  uint32_t volatile* cl_l1 = (uint32_t *) CL_L1_BASE;
  uint32_t *ptr;
  int dbg_val;
  uint32_t loading = 0;


  //Cluster L1 init
  // printf("[OpenTitan🐯] zero-ing cluster SPM...\r\n");
  // printf("[OpenTitan🐯] 0%%...");
  // for(int i = 0; i < 0x20000; i++){
  //   cl_l1[i] = 0x0;
    
  //   if ( (i % (0x20000 / 5)) == 0){
  //     printf("[OpenTitan🐯] %d %%... \t", (loading + 20));
  //   }
  // }

  printf("\r\n");

  //init plaintext di 16 byte in L2 (pacchetto di cifratura AES 128bit)
  for(int i = 0; i < 4; i++){
    l2[i] = 0xFFFFFFFF;
    printf("%x - @%x: %x\r\n", i, &l2[i], l2[i]);
  }

    for(int i = 4; i < 8; i++){
    l2[i] = 0x0;
    printf("%x - @%x: %x\r\n", i, &l2[i], l2[i]);
  }

  // int next = issue_idma_transaction((uint32_t) (CL_L1_BASE), (uint32_t) (CL_L1_BASE + 16), 16);
  // wait_for_idma_eot(next);

  // // // Initialize key shares correctly
  // mmio_region_t aes = mmio_region_from_addr(TOP_EARLGREY_AES_BASE_ADDR);
  // // Wait for IDLE
  // while(!mmio_region_get_bit32(aes, AES_STATUS_REG_OFFSET, AES_STATUS_IDLE_BIT));
  // for (size_t i = 0; i < 8; i++) {
  //   mmio_region_write32(aes,
  //       _aes_get_keyreg(i),
  //       AesKey[i]);          // SHARE0 = FF
  //   mmio_region_write32(aes,
  //       _aes_get_keyreg(i + 8),
  //       0x00000000);         // SHARE1 = 0
  // }


  uint32_t AestestIv[4] = {
    0x00000000, 0x00000000,
    0x00000000, 0x00000000
  };

  idma_transfer_aes(0, (int) (L2_BASE), (int) (CL_L1_BASE + 48), (uint32_t*) AestestIv);

  int next = issue_idma_transaction((int) (CL_L1_BASE + 48), (int) (L2_BASE + 16), 16);
  wait_for_idma_eot(next);



  ptr = (uint32_t*) L2_BASE;
  for(int i = 0; i < 4; i++){
    printf("%d - %x: %x \r\n", i, &ptr[i+4], ptr[i+4]);
  }

  printf("end\r\n");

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


  }
  
   *PLIC_CLAIM_COMPLETE = iid;

  
   return;
}