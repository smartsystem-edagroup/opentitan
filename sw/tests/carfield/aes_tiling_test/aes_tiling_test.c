// Copyright lowRISC contributors.
// Licensed under the Apache License, Version 2.0, see LICENSE for details.
// SPDX-License-Identifier: Apache-2.0

#include <stdint.h>

#include "hw/top_earlgrey/sw/autogen/top_earlgrey.h"

#include "sw/device/lib/testing/test_framework/ottf_main.h"
#include "sw/device/lib/testing/test_framework/check.h"
#include "sw/device/lib/dif/dif_uart.h"

#include "sw/device/silicon_creator/rom/uart.h"
#include "sw/device/silicon_creator/rom/string_lib.h"

//import from AES test
#include "sw/device/lib/arch/device.h"
#include "sw/device/lib/base/mmio.h"
#include "sw/device/lib/base/bitfield.h"
#include "sw/device/lib/base/memory.h"


//generated with regtool.py
#include "aes_regs.h"

#include <stdbool.h>
#include "mbox.h"

#include "idma.h"
#include "cluster.h"
#include "utils.h"
#include "hashmap.h"




//#########################################################
//############## SIMULAZIONE TILING########################
/* 

CLUSTER_MAIN_CORE fa ciclo su una matrice di N words (pesi cifrati) che manda in "tiles" di M bytes

PROBLEMA:
    - dobbiamo far si che OT riconosca di essere all'interno di uno specifico tiling loop,
      in modo che l'operazione di aes_init() dell'acceleratore AES avvenga correttamente,
      ovvero selezionando l'IV giusto. 
POSSIBILE SOLUZIONE:

    ################################
    ***In Deeploy***
    - aggiungere in cl_task un campo "tiling_id" (uint32_t) in modo da permettere l'identificazione della matrice a cui 
      appartiene il tile all'interno del tiling loop. Si potrebbe calcolare l'hash md5 (o simile) della string contenuta
      nel parametro ${size} e troncarlo a 32bit:

      ${size} = "DeeployNetwork_TILING_CODEGEN_L1__MERGE_CONVRQ_PASS_3_weight_size[TILING_I]"
      md5(${size}) = 0f6c1a6d9c5b3a3c2c8e1c6a4f9d9c58

      cl_task.tiling_id = 0x0f6c1a6d;
    #################################### !!! ->in una singola iterazione di tiling vengono trasferite più tiles di diverse matrici

    QUI:
    DeeployNetwork_TILING_CODEGEN_L1__MERGE_CONVRQ_PASS_3_weight_size
    sono memorizzati i size delle tiles dei weights. In questo caso abbiamo 2 tiles, una da 51264 e una da 22464.
    ========> da qui si nota che il parametro L1 size di Deeploy deve essere basato sulla L1 disponibile in OT
    ========> di default ora Deeploy imposta un L1 size di 64K : troppo considerando che OT mette a disposizione 64K totali.

    Su OT possiamo tenere traccia del tiling eseguito/da eseguire 
    tramite una lista/map che contenga (key, value) pairs corrispondenti a (tiling_id, sent_bytes)
    così sarà possibile aggiornare l'IV da usare con la formula
    count(IV_new) = count(IV_old) + AES_offset 
                  = count(IV_old) + (sent_bytes/16) 
    
    (Da verificare) L'IV in OT, nel caso di AES_CTR è composto da 128bit (16 bytes).
                    - 96bit di counter
                    - 32 bit di nonce 
    
    Basta quindi aggiornare i primi 96 bit sommando (sent_bytes/16)


*/
//#########################################################

//### AES CTR ###

#define N_BYTES 128
#define N_WORDS 32

static const uint32_t AesKey[8] = {
    0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
    0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF
};

static const uint32_t AesIv[4] = {
    0x00000000, 0x00000000,
    0x00000000, 0x00000000
};

static int32_t weight_matrix[32] = {
    561155.0,  2194044.0,  -1061528.0, 1178511.0,  -1096323.0, 2415300.0,  1107346.0,  1363723.0,  -2055186.0, 460669.0,  -3768410.0,
    5545545.0, -2604911.0, 2932666.0,  -3030304.0, -4794418.0, -1349415.0, -6316265.0, -4158584.0, 1448225.0,  1840797.0, 5416469.0,
    1522297.0, -4327360.0, -1195037.0, -1455366.0, 2575324.0,  -6230536.0, -2101805.0, 900901.0,   -5063292.0, -1860135.0};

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





/*
* iDMA transfer function (AES CTR algorithm)
*   16-byte DMA transfer with support for AES encryption and decryption
*   - flag:
*           0: from plaintext to ciphertext
*           1: from ciphertext to plaintext
*/

void aes_init(uint32_t* aes_iv) {

  mmio_region_t aes;
  uint32_t reg;

  uint32_t* tcdm = (uint32_t*) TCDM_BASE;

  //printf_init();
  utils_entropy_init();

  int next = 0;

  //printf("[OpenTitan🐯] AES Setup START\r\n");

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
            aes_iv[i]);         //IV Parametro della funzione
      }
  }


}

int main(int argc, char **argv) {

  //TODO: import astral_uart_init in opentitan/common 
  //WARNING: rom/silicon_creator/uart.h has been modified to support astral architecture

  astral_uart_init(50000000, 115200);

  //-----------PLIC-------------------------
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
  //-----------PLIC-------------------------


  mmio_region_t aes;
  aes = mmio_region_from_addr(TOP_EARLGREY_AES_BASE_ADDR);
  
 uint32_t AesTestIv[4] = {
    0x00000000, 0x00000000,
    0x00000000, 0xCACACACA
  };

  //AES setup
  aes_init(AesTestIv);

  //---------------ENCRYPTION OF INT32_T MATRIX UTILITY----BEGIN----
 
  uint32_t weight_matrix_encrypted[N_WORDS];
  int32_t weight_matrix_decrypted[N_WORDS];
  int32_t* weight_cast = (int32_t *) weight_matrix;

  int count_aes = 0;
  int count = 0;

  for (uint32_t i=0; i<N_WORDS; i ++) {
      printf("PLAINTEXT[%d]: %X \r\n", i, weight_matrix[i]);
      mmio_region_write32(aes, _aes_get_datainreg(count_aes), weight_matrix[i]);
      count_aes++;

      if(count_aes == 4){
        while(!mmio_region_get_bit32(aes, AES_STATUS_REG_OFFSET, AES_STATUS_OUTPUT_VALID_BIT));
        printf("[ENCRYPTION MODE] plaintext encrypted!\r\n");

        for (size_t j = 0; j < 4; j++) {
        weight_matrix_encrypted[j + count] = mmio_region_read32(aes, AES_DATA_OUT_0_REG_OFFSET + j*4);
        printf("CIPHERTEXT[%d]: %X \r\n", j + count, weight_matrix_encrypted[j + count]);

      }
        count += 4;
        count_aes = 0;
      }

  }

  printf("ENCRYPTED MATRIX: \r\n");

  printf("static int32_t DeeployNetwork_RequantShiftadd_tensor[%d] = { ",N_WORDS);
  for (int i = 0; i < N_WORDS ; i++){
    printf("0x%X, ", weight_matrix_encrypted[i]);
    if((i % 8) == 0)
      printf("\r\n");
  }
  printf("\r\n};\r\n");

  printf("---------------\r\n");
  //AES setup
  aes_init(AesTestIv);
  count_aes = 0;
  count = 0;
  

  for (uint32_t i=0; i<N_WORDS; i ++) {
      printf("CIPHERTEXT[%d]: %X \r\n", i, weight_matrix_encrypted[i]);
      mmio_region_write32(aes, _aes_get_datainreg(count_aes), weight_matrix_encrypted[i]);
      count_aes++;

      if(count_aes == 4){
        while(!mmio_region_get_bit32(aes, AES_STATUS_REG_OFFSET, AES_STATUS_OUTPUT_VALID_BIT));
        printf("[DECRYPTION MODE] ciphertext decrypted!\r\n");

        for (size_t j = 0; j < 4; j++) {
        weight_matrix_decrypted[j + count] = mmio_region_read32(aes, AES_DATA_OUT_0_REG_OFFSET + j*4);
        printf("PLAINTEXT[%d]: %X \r\n", j + count, weight_matrix_decrypted[j + count]);

      }
        count += 4;
        count_aes = 0;
      }

  }

  printf("DECRYPTED MATRIX: \r\n");

  printf("static int32_t DeeployNetwork_RequantShiftadd_tensor[%d] = { ",N_WORDS);
  for (int i = 0; i < N_WORDS ; i++){
    printf("%d, ", weight_matrix_decrypted[i]);
    if((i % 8) == 0)
      printf("\r\n");
  }
  printf("\r\n};\r\n");




 //---------------ENCRYPTION OF INT32_T MATRIX UTILITY----END----

 //---------ENCRYPTION OF WEIGHT MATRIX UTILITY----BEGIN-----------


  //864 bytes == 216 4-bytes word
  // uint32_t weight_matrix_encrypted[N_WORDS];
  // uint32_t weight_matrix_decrypted[N_WORDS];
  
  // uint32_t* weight_cast = (uint32_t *) weight_matrix;
  // int count_aes = 0;
  // int count = 0;

  // for (uint32_t i=0; i<N_BYTES; i += 4) {
  //     // printf("PLAINTEXT[%d]: %X \r\n", i, from_int8(&weight_matrix[i]));
  //     mmio_region_write32(aes, _aes_get_datainreg(count_aes), from_int8(&weight_matrix[i]));
  //     count_aes++;

  //     if(count_aes == 4){
  //       while(!mmio_region_get_bit32(aes, AES_STATUS_REG_OFFSET, AES_STATUS_OUTPUT_VALID_BIT));
  //       // printf("[ENCRYPTION MODE] plaintext encrypted!\r\n");

  //       for (size_t j = 0; j < 4; j++) {
  //       weight_matrix_encrypted[j + count] = mmio_region_read32(aes, AES_DATA_OUT_0_REG_OFFSET + j*4);
  //       // printf("CIPHERTEXT[%d]: %X \r\n", j + count, weight_matrix_encrypted[j + count]);

  //     }
  //       count += 4;
  //       count_aes = 0;
  //     }

  // }


  // printf("ENCRYPTED MATRIX: \r\n");

  // printf("static uint32_t weight_matrix[%d] = { ",N_WORDS);
  // for (int i = 0; i < N_WORDS ; i++){
  //   printf("0x%X, ", weight_matrix_encrypted[i]);
  //   if((i % 8) == 0)
  //     printf("\r\n");
  // }
  // printf("\r\n};\r\n");


  // printf("---------------\r\n");
  // //AES setup
  // aes_init(AesTestIv);
  // count_aes = 0;
  // count = 0;
  

  // for (uint32_t i=0; i<N_WORDS; i ++) {
  //     // printf("CIPHERTEXT[%d]: %X \r\n", i, weight_matrix_encrypted[i]);
  //     mmio_region_write32(aes, _aes_get_datainreg(count_aes), weight_matrix_encrypted[i]);
  //     count_aes++;

  //     if(count_aes == 4){
  //       while(!mmio_region_get_bit32(aes, AES_STATUS_REG_OFFSET, AES_STATUS_OUTPUT_VALID_BIT));
  //       // printf("[DECRYPTION MODE] ciphertext decrypted!\r\n");

  //       for (size_t j = 0; j < 4; j++) {
  //       weight_matrix_decrypted[j + count] = mmio_region_read32(aes, AES_DATA_OUT_0_REG_OFFSET + j*4);
  //       // printf("PLAINTEXT[%d]: %X \r\n", j + count, weight_matrix_decrypted[j + count]);

  //     }
  //       count += 4;
  //       count_aes = 0;
  //     }

  // }

  // printf("DECRYPTED MATRIX: \r\n");

  // printf("static uint32_t decrypted_weight_matrix[%d] = { ",N_WORDS);
  // for (int i = 0; i < N_WORDS ; i++){
  //   printf("0x%X, ", weight_matrix_decrypted[i]);
  //   if((i % 8) == 0)
  //     printf("\r\n");
  // }
  // printf("\r\n};\r\n");


  while(1){
      // printf("OpenTitan🐯: Going wfi...\r\n");
      asm volatile("fence rw,rw" ::: "memory");
      asm volatile("wfi" ::: "memory");
      asm volatile("fence rw,rw" ::: "memory");
  }


  return 0;
}

uint32_t  AesTestIv[4] = {
          0x00000000, 0x00000000,
          0x00000000, 0xCACACACA
        };



void external_irq_handler(void) {

  uint32_t volatile * tcdm = (uint32_t *) TCDM_BASE;
  uint32_t iid = *PLIC_CLAIM_COMPLETE;
  if (iid == 0) {
    return;
  }

  if(iid == 159){

      memory_transfer_operation_t *cl_task;
      int next;
    
      mb_write(0x1, MBOX_CAR_INT_RCV_CLR(1));  
      mb_write(0x1, MBOX_CAR_INT_SND_CLR(1));

      uint32_t letter0 = 0x0;       //struct addr
      uint32_t letter1 = 0x0;   //type transfer

      mailbox_read(1, &letter0, &letter1);

      if(letter1 & INIT_MASK){
        if(letter1 & CLEAR_MASK){
          hashmap_init();
          goto end_handler;
        }

        printf("[OT] Hi! I am initing, letter0 = %x, letter1 = %x\r\n",letter0,letter1);
        goto end_handler;
      }

      debug_print_transfer(letter0,letter1);

      cl_task = (memory_transfer_operation_t *) letter0;

      if(cl_task->src < 0x50000000 ){
        cl_task->src += CLUSTER_SPM_BASE_ADDR;
      }else if (cl_task->dst < 0x50000000){
        cl_task->dst += 0x50000000;
      }

      //cl_task->size => n. of bytes

      uint32_t volatile * cl_src = (uint32_t *) cl_task->src;
      if((letter1 & SECURE_MASK)){
      //if(0){
        if ((letter1 & WEIGHT_MASK)){


          mmio_region_t aes;
          aes = mmio_region_from_addr(TOP_EARLGREY_AES_BASE_ADDR);
          aes_init(AesTestIv);

          idma_issue_1d((uint32_t) cl_task->src,(uint32_t) tcdm, (cl_task->size));
          
          uint32_t count_aes = 0;
          uint32_t count = 0;
          uint32_t cur ;

          for (uint32_t i=0; i < ((cl_task->size)/4); i++) {
              mmio_region_write32(aes, _aes_get_datainreg(count_aes), tcdm[i*4]);
              count_aes++;

              if(count_aes == 4){
                while(!mmio_region_get_bit32(aes, AES_STATUS_REG_OFFSET, AES_STATUS_OUTPUT_VALID_BIT));
                for (size_t j = 0; j < 4; j++) {
                tcdm[(j + count)*4] = mmio_region_read32(aes, AES_DATA_OUT_0_REG_OFFSET + j*4);
                cur = tcdm[j + count];

              }
                count += 4;
                count_aes = 0;
              }

          }

          //TODO : get IV to test how it is manipulated
          for(int i = 0 ; i < 4; i++){
            AesTestIv[i] = mmio_region_read32(aes,_aes_get_ivreg(i));
            printf("iv[%d] = %x ",i,AesTestIv[i]);
          }

          printf("\r\n");



          



          int buff;
          // idma_issue_1d((uint32_t) TCDM_BASE, (uint32_t) cl_task->dst, 4*(cl_task->size));
          
          buff = idma_issue_1d((uint32_t) TCDM_BASE, (uint32_t) cl_task->dst, (cl_task->size));
          wait_for_idma_eot(buff);

          
        }else{

          uint32_t AesTestIv[4] = {
          0x00000000, 0x00000000,
          0x00000000, 0xCACACACA
          };

          mmio_region_t aes;
          aes = mmio_region_from_addr(TOP_EARLGREY_AES_BASE_ADDR);
          aes_init(AesTestIv);

          //letter1 & OPERATION_MASK , se 1 ext to local, se 0 loc to ext
          idma_issue_1d((uint32_t) cl_task->src,(uint32_t) tcdm, (cl_task->size));

          uint32_t count_aes = 0;
          uint32_t count = 0;
          uint32_t cur ;

          for (uint32_t i=0; i < ((cl_task->size)/4); i++) {
              mmio_region_write32(aes, _aes_get_datainreg(count_aes), tcdm[i*4]);
              count_aes++;

              if(count_aes == 4){
                while(!mmio_region_get_bit32(aes, AES_STATUS_REG_OFFSET, AES_STATUS_OUTPUT_VALID_BIT));
                for (size_t j = 0; j < 4; j++) {
                tcdm[(j + count)*4] = mmio_region_read32(aes, AES_DATA_OUT_0_REG_OFFSET + j*4);
                cur = tcdm[j + count];

              }
                count += 4;
                count_aes = 0;
              }

          }

          int buff;
          // idma_issue_1d((uint32_t) TCDM_BASE, (uint32_t) cl_task->dst, 4*(cl_task->size));
          
          buff = idma_issue_1d((uint32_t) TCDM_BASE, (uint32_t) cl_task->dst, (cl_task->size));
          //buff = idma_issue_1d((uint32_t) cl_task->src, (uint32_t) cl_task->dst, (uint32_t) (cl_task->size));
          
          wait_for_idma_eot(buff);
         
        }
      }else{
          next = idma_issue_1d((uint32_t) cl_task->src, (uint32_t) cl_task->dst, (uint32_t) cl_task->size);
          wait_for_idma_eot(next);
      }

      if((letter1 & GEOMETRY_MASK)  != 0){
        issue_idma_2d_emulated_ext_strided((uint32_t) cl_task->src, 
                                      (uint32_t) cl_task->dst, 
                                      (uint32_t) cl_task->size_1d, 
                                      (uint32_t) cl_task->dst_stride, 
                                      (uint32_t) cl_task->repetitions);
      }

end_handler:
      //triggering cluster EU
      uint32_t value = (uint32_t) 0x1;                                        //Cluster coreSet mask (0x1 = core0)
      uint32_t* eu_addr = (uint32_t *) eu_evt_trig_cluster_addr(IDMA_EVENT);  //Computing eu doorbell address
      
      //ringing EU
      *eu_addr = value;
  
    }
    *PLIC_CLAIM_COMPLETE = iid;
    return;
}




