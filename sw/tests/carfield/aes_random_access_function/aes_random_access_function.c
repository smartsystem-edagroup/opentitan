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
#include <string.h>
#include "mbox.h"

#include "idma.h"
#include "cluster.h"
#include "utils.h"
#include "hashmap.h"

#define N_BYTES 4096
#define N_WORDS (N_BYTES/4)

static buffering_2d_t buffer2d;
enum operation_enum {ENCRYPTION,DECRYPTION};
void issue_secure_1d_transfer(uint32_t src, uint32_t dst, uint32_t size,enum operation_enum operation,bool push_next);
void issue_idma_2d_secure_emulated_ext_strided_dec(uint32_t src, uint32_t dst, uint32_t len, uint32_t d_stride, uint32_t reps);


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




void aes_init(uint32_t* aes_iv, uint32_t *aes_key) {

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
        aes_key[i]);          // SHARE0 = FF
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

uint32_t  AesTestIv[4] = {
          0x00000000, 0x00000000,
          0x00000000, 0xCACACACA
        };

uint32_t  AesTestKey[8] = {
  0x00000000, 0x00000000,
  0x00000000, 0xCACACACA,
  0x00000000, 0x00000000,
  0x00000000, 0xCACACACA,
};



int main(int argc, char **argv) {

  buffer2d.transfer_id = 0;

  //TODO: import astral_uart_init in opentitan/common 
  //WARNING: rom/silicon_creator/uart.h has been modified to support astral architecture

  astral_uart_init(50000000, 115200);

  hashmap_init();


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

   uint32_t AesTestKey[8] = {
    0x00000000, 0x00000000,
    0x00000000, 0xCACACACA,
    0xFFFFFFFF, 0xFFFFFFFF,
    0xFFFFFFFF, 0xFFFFFFFF
  };

  //AES setup
  aes_init(AesTestIv, AesTestKey);

  while(1){
      // printf("OpenTitan🐯: Going wfi...\r\n");
      asm volatile("fence rw,rw" ::: "memory");
      asm volatile("wfi" ::: "memory");
      asm volatile("fence rw,rw" ::: "memory");
  }


  return 0;
}

static volatile int8_t *pointer = 0;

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

      uint32_t letter0 = 0x0;   //struct addr
      uint32_t letter1 = 0x0;   //type transfer

      mailbox_read(1, &letter0, &letter1);

      // debug_print_transfer(letter0,letter1);

      if(letter1 & INIT_MASK){
        if(letter1 & CLEAR_MASK){
          printf("[OT] Clearing hashmap...\r\n");
          //hashmap_init();
          goto end_handler;
        }
        printf("[OT] Hi! I am initializing, letter0 = %x, letter1 = %x\r\n",letter0,letter1);
        goto end_handler;
      }

      cl_task = (memory_transfer_operation_t *) letter0;

      printf("---TASK %x ----\r\n",cl_task->transfer_id);
      printf("Hashmap is now %d/%d",hashmap_get_count(),TABLE_SIZE);


      if(cl_task->src < 0x50000000 ){
        cl_task->src += CLUSTER_SPM_BASE_ADDR;
      }else if (cl_task->dst < 0x50000000){
        cl_task->dst += 0x50000000;
      }

      mmio_region_t aes;
      aes = mmio_region_from_addr(TOP_EARLGREY_AES_BASE_ADDR);
      //cl_task->size => n. of bytes

      uint32_t cluster_father = 0x0;


      if(((letter1 & SECURE_MASK) && !(letter1 & GEOMETRY_MASK))){

        issue_secure_1d_transfer((uint32_t)cl_task->src,(uint32_t) cl_task->dst,cl_task->size,(letter1 & OPERATION_MASK)?DECRYPTION:ENCRYPTION,true);
  
      }else{
          if(!(letter1 & GEOMETRY_MASK)){
            printf("NON SICURO\r\n");
            // printf("Transferring transfer_id : %x\r\n", cl_task->transfer_id);
            next = idma_issue_1d((uint32_t) cl_task->src, (uint32_t) cl_task->dst, (uint32_t) cl_task->size);
            wait_for_idma_eot(next);
          }

      }

      

      if(letter1 & GEOMETRY_MASK){
        if((letter1 & SECURE_MASK)){

          printf("Transfer id : %x\r\n",cl_task->transfer_id);


          if(letter1 & OPERATION_MASK){
            printf("SECURE 2D DECRYPTION\r\n");

            printf("Len = %d\r\n",cl_task->size_1d);

            issue_idma_2d_secure_emulated_ext_strided_dec((uint32_t)cl_task->src,(uint32_t)cl_task->dst, cl_task->size_1d, cl_task->dst_stride,cl_task->repetitions);

          }
          else{

          printf("SECURE 2D ENCRYPTION\r\n");
          printf("current transfer id = %x cl_task->id = %x\r\n",buffer2d.transfer_id,cl_task->transfer_id);
          //Aes key e Iv ci sono
          //father anche

          if(buffer2d.transfer_id != cl_task->transfer_id){
              printf("2D BUFFER INIT!!!!!!!!!!! \r\n");
              printf("repetitions: %d\r\n", cl_task->repetitions);
              printf("stride: %d\r\n", cl_task->dst_stride);
              if(cl_task->repetitions == 1){
                buffer2d.size_total = 2048;
              }
              else{
                buffer2d.size_total = (uint32_t) cl_task->dst_stride * cl_task->repetitions;
              }

              printf("size_total: %d\r\n", buffer2d.size_total);            
              buffer2d.size_partial = (uint32_t) 0;
              buffer2d.transfer_id = (uint32_t) cl_task->transfer_id;
              //buffer2d.start = (uint32_t ) (0x50200000 - buffer2d.size_total); 
              // buffer2d.start = (uint32_t ) (0x50100000); 
              buffer2d.start = (uint32_t ) (0x80070000); 

              buffer2d.dst = (uint32_t) cl_task->dst;
              printf("COMPUTING 2D BUFFER START @ %x\r\n", buffer2d.start);

              //  printf("VS CLUSTER:\r\n\r\n");
              //   for(int i = 0; i < buffer2d.size_total/4 ; i++){
              // printf("%x ",((uint32_t *)cl_task->src)[i]);
              // if(i != 0 && i % 16 == 0){
              //   printf("\r\n");
              // }
            }

          else{
              printf("Size 1d : %d\r\n",cl_task->size_1d);
              printf("repetitions: %d\r\n", cl_task->repetitions);
              printf("stride: %d\r\n", cl_task->dst_stride);
              printf("buffer2d start = %x\r\n",buffer2d.start);
              printf("buffer2d.dst  = %x\r\n",buffer2d.dst);
              printf("PARTIAL SIZE (already buffered) = %d\r\n",buffer2d.size_partial);
          }

          // printf("TILE BEGIN\r\n");

          // for(int i = 0; i < cl_task->repetitions ; i++){
          //   for(int j = 0 ; j < cl_task->size_1d; j++){
          //     printf("@%x= %x \t", &((uint8_t *)cl_task->src)[(i * cl_task->size_1d) + j], ((uint8_t *)cl_task->src)[(i * cl_task->size_1d) + j]);
          //   }
          //   printf("\r\n");
          // }

          // printf("TILE END-------\r\n");
          issue_idma_2d_emulated_ext_strided((uint32_t) cl_task->src, 
          (uint32_t) buffer2d.start, 
          (uint32_t) cl_task->size_1d, 
          (uint32_t) cl_task->dst_stride, 
          (uint32_t) cl_task->repetitions);


          buffer2d.start += (uint32_t) cl_task->size_1d;
          printf("Partial = %d, total = %d\r\n",buffer2d.size_partial,buffer2d.size_total);
          buffer2d.size_partial += cl_task->size_1d * cl_task->repetitions;

          if(buffer2d.size_total == buffer2d.size_partial){
          
            printf("2D TRANSFER END, STARTING ENCRYPTION...\r\n");
            //CIFRA/DECIFRA e TRASFERISCI IN DST (cluster/l2)
            AesTestIv[0]= 0x0;
            AesTestIv[1]= 0x0;
            AesTestIv[2]= 0x0;
            AesTestIv[3]= 0xCACACACA;

            AesTestKey[0]= 0xABCDEABC;
            AesTestKey[1]= 0x0;
            AesTestKey[2]= 0xFFFFFFFF;
            AesTestKey[3]= 0xCAAAAAAA;
            AesTestKey[4]= 0x0;
            AesTestKey[5]= 0xFFFFFFFF;
            AesTestKey[6]= 0xFFFFFFFF;
            AesTestKey[7]= 0xFFFFFFFF;     



            aes_init(AesTestIv, AesTestKey);
            printf("Initializing AES with IV : %X %X %X %X\r\n", AesTestIv[0],AesTestIv[1],AesTestIv[2],AesTestIv[3]);
            printf("Initializing AES with KEY : %X %X %X %X %X %X %X %X\r\n", AesTestKey[0],AesTestKey[1],AesTestKey[2],AesTestKey[3],AesTestKey[4],AesTestKey[5],AesTestKey[6],AesTestKey[7]);
          


          // uint32_t volatile * start_addr = (uint32_t *) (0x50100000); 
          uint32_t volatile * start_addr = (uint32_t *) (0x80070000); 

          // printf("MATRICE COMPLETA LESGO\r\n");
          // int rows = cl_task->repetitions;
          // int columns = (buffer2d.size_total) / cl_task->repetitions;
          // printf("Rows = %d, Coolumns = %d\r\n",rows,columns);
          // // uint32_t cur22=0;
          //   for(int i = 0; i < rows; i++){
          //     for(int j = 0; j < columns; j++){
          //       printf("MAT[%d] = %x\t",i*columns + j,((uint8_t *)start_addr)[((i*columns)+j)]);

          //     }
          //     printf("\r\n");
          //   }
          
          printf("STARTING AES OPERATIONS @ %x\r\n", start_addr);
          uint32_t count = 0;
          uint32_t cur;

          for (uint32_t i=0; i < (buffer2d.size_total/4); i+=4) {

            // // printf("ENCRYPTING PAYLOAD: %x %x %x %x \r\n", start_addr[i*4], start_addr[(i+1)*4], start_addr[(i+2)*4], start_addr[(i+3)*4]);
            // mmio_region_write32(aes, _aes_get_datainreg(0), start_addr[i*4]);
            // mmio_region_write32(aes, _aes_get_datainreg(1), start_addr[(i+1)*4]);
            // mmio_region_write32(aes, _aes_get_datainreg(2), start_addr[(i+2)*4]);
            // mmio_region_write32(aes, _aes_get_datainreg(3), start_addr[(i+3)*4]);

            //L1 version, just for the sake of trying without that faulty tcdm
            // printf("ENCRYPTING PAYLOAD: %x %x %x %x \r\n", start_addr[i], start_addr[(i+1)], start_addr[(i+2)], start_addr[(i+3)]);
            mmio_region_write32(aes, _aes_get_datainreg(0), start_addr[i]);
            mmio_region_write32(aes, _aes_get_datainreg(1), start_addr[(i+1)]);
            mmio_region_write32(aes, _aes_get_datainreg(2), start_addr[(i+2)]);
            mmio_region_write32(aes, _aes_get_datainreg(3), start_addr[(i+3)]);

          
            while(!mmio_region_get_bit32(aes, AES_STATUS_REG_OFFSET, AES_STATUS_OUTPUT_VALID_BIT));
            for (size_t j = 0; j < 4; j++) {
              tcdm[(j + count)*4] = mmio_region_read32(aes, AES_DATA_OUT_0_REG_OFFSET + j*4);
              cur = tcdm[j + count];
              // printf("CUR: %x\r\n", tcdm[(j + count)*4]);

            }
              count += 4;
          }

          // printf("Encrypted payload\r\n");

          // for(int i = 0; i < buffer2d.size_total/4 ; i++){
          //   printf("%x, ",tcdm[i*4]);
          //   if(i != 0 && i % 16 == 0){
          //     printf("\r\n");
          //   }
          // }

            printf("DONE ENCRYPTING, MOVING DATA @ %x\r\n",buffer2d.dst);
            hashmap_push_random((uint32_t) buffer2d.dst, (uint32_t) buffer2d.dst, AesTestIv, AesTestKey);

              //next = idma_issue_1d((uint32_t) start_addr, (uint32_t) buffer2d.dst, (uint32_t) buffer2d.size_total);
            next = idma_issue_1d((uint32_t) TCDM_BASE, (uint32_t) buffer2d.dst, (uint32_t) buffer2d.size_total);
            
            //next = idma_issue_1d((uint32_t) (uint32_t *) (0x80020000 - buffer2d.size_total), (uint32_t) buffer2d.dst, (uint32_t) buffer2d.size_total);
            wait_for_idma_eot(next);        
            
            buffer2d.size_total = 0;
            buffer2d.transfer_id = 0;
            buffer2d.start = 0;
            buffer2d.size_partial = 0;
            buffer2d.dst = 0;
            

          }

          }



        }else{
          printf("NON-SECURE 2D\r\n");
          printf("cl_task->src = %x\r\n", cl_task->src);
          printf("cl_task->dst = %x\r\n", cl_task->dst);
          printf("cl_task->size_1d = %d\r\n", cl_task->size_1d);
          printf("cl_task->dst_stride = %d\r\n", cl_task->dst_stride);
          printf("cl_task->repetitions = %d\r\n\r\n", cl_task->repetitions);

          issue_idma_2d_emulated_ext_strided((uint32_t) cl_task->src, 
                              (uint32_t) cl_task->dst, 
                              (uint32_t) cl_task->size_1d, 
                              (uint32_t) cl_task->dst_stride, 
                              (uint32_t) cl_task->repetitions);
        }

        // if(*pointer == 0){
        //   pointer =(int8_t *) cl_task->dst;
        // }
        // else{

        // printf("MATRICE COMPLETA LESGO\r\n");
        //     int rows = cl_task->repetitions;
        //     int columns = (cl_task->dst_stride * cl_task->repetitions) / cl_task->repetitions;
        //     printf("Rows = %d, Coolumns = %d\r\n",rows,columns);
        //     uint32_t cur22=0;
        //       for(int i = 0; i < rows; i++){
        //         for(int j = 0; j < columns; j++){
        //           printf("MAT[%d] = %x\t",i*columns + j,((uint8_t *)pointer)[((i*columns)+j)]);

        //         }
        //         printf("\r\n");
        //       }
        // }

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





void issue_secure_1d_transfer(uint32_t src, uint32_t dst, uint32_t size,enum operation_enum operation,bool push_next){

  volatile uint32_t *tcdm = (uint32_t *)TCDM_BASE;

  mmio_region_t aes = mmio_region_from_addr(TOP_EARLGREY_AES_BASE_ADDR);

  printf("Issued secure 1d, src = %x, dst = %x\r\n",src,dst);

  uint32_t cluster_father = 0x0;

          //IPOTESI per buttare transfer id
          int hashRet = hashmap_get_random((uint32_t)(src), &cluster_father, AesTestIv, AesTestKey);
            if(hashRet == HM_FALSE){ 
                if(operation == DECRYPTION){
                    //sto decifrando e non trovo niente => sono pesi
                    printf("1) I'm decrypting 2) Not found in hashmap ====> IT'S A WEIGHT TRANSFER!\r\n");
                  
                    AesTestKey[0]= 0xFFFFFFFF;
                    AesTestKey[1]= 0xFFFFFFFF;
                    AesTestKey[2]= 0xFFFFFFFF;
                    AesTestKey[3]= 0xFFFFFFFF;
                    AesTestKey[4]= 0xFFFFFFFF;
                    AesTestKey[5]= 0xFFFFFFFF;
                    AesTestKey[6]= 0xFFFFFFFF;
                    AesTestKey[7]= 0xFFFFFFFF;        

                    AesTestIv[0]= 0x0;
                    AesTestIv[1]= 0x0;
                    AesTestIv[2]= 0x0;
                    AesTestIv[3]= 0xCACACACA;
                    
                    cluster_father = (uint32_t) src;
                    uint32_t next_src = (uint32_t) src + (uint32_t) size;
                    hashmap_pop((uint32_t)src);
                    hashmap_push_random(next_src, cluster_father, AesTestIv, AesTestKey);

                }else{
                  //non sto decifrando e non trovo niente => sto cifrando attivazioni quindi pusho (dst questa volta) e cifro 
                    
                    cluster_father = (uint32_t) dst;
                    printf("ENCRYPTION, pushing dst = %x , IV and key\r\n", cluster_father);

                    AesTestKey[0]= 0x0;
                    AesTestKey[1]= (uint32_t) dst;
                    AesTestKey[2]= 0x0;
                    AesTestKey[3]= 0x0;
                    AesTestKey[4]= (uint32_t) dst;
                    AesTestKey[5]= 0x0;
                    AesTestKey[6]= (uint32_t) dst;
                    AesTestKey[7]= (uint32_t) dst;        

                    AesTestIv[0]= 0x0;
                    AesTestIv[1]= 0x0;
                    AesTestIv[2]= (uint32_t) dst;
                    AesTestIv[3]= 0xCACACACA;


                    hashmap_push_random((uint32_t) dst, cluster_father, AesTestIv, AesTestKey);

                    //!!!!
                    //>>>>>RIPORTO CLUSTER_FATHER A SRC, ALTRIMENTI SI ROMPE LOGICA DI IV UPDATE
                    cluster_father = (uint32_t) src;
                } 
            }else{
                //devo solo aggiornare la prossima source se sto decifrando
                if(operation == DECRYPTION){
                  //sto decifrando => tutto ok!
                  printf("Transfer in hashmap!\r\n");
                  printf("Decrypting data from %X\r\n", (uint32_t) src);
                  uint32_t next_src = (uint32_t) src + (uint32_t) size;
                  if(push_next)
                    hashmap_push_random(next_src, cluster_father, AesTestIv, AesTestKey);
                }else{
                  //trovo in hashmap l'indirizzo, ma sto cifrando... ERROR
                  printf("ERROR!!!!!!!!!!\r\n");
                  printf("Going to sleep..."); 
                  asm volatile ("wfi");
                }
            }
        
          printf("SECURE 1D\r\n");


            uint32_t updated_src = (uint32_t) TCDM_BASE;

            //check di alignment per src_address
            //se il src address è in mezzo a un pacchetto da 16 byte, mi sposto indietro
            //per allinearlo a 16 byte
            uint32_t mod = ((uint32_t) src - (uint32_t) cluster_father) % 16;
            uint32_t aligned_src = (uint32_t) src;
            uint32_t aligned_size = size;
            if(mod != 0){
              aligned_src = (uint32_t) src - mod;
              aligned_size += mod;
              updated_src += mod;
            }

            //check di alignment per end_address (src+size)
            //se l'end address è in mezzo a un pacchetto da 16 byte, mi sposto avanti
            //per allinearlo a 16 byte
            bool misaligned_end = false;
            mod = (((uint32_t) src + (uint32_t) size) - (uint32_t) cluster_father) % 16;
            if(mod != 0){
              aligned_size += 16 - mod;
              misaligned_end = true;
            }

            //AES INIT with computed IV
            uint32_t count_iv = (aligned_src - cluster_father) / 16;
            //add_units_128(AesTestIv, count_iv);
            if(count_iv != 0){
              printf("I'm updating IV...\r\n");
              add_u128_leword_visual(AesTestIv, count_iv);
            }

            aes_init(AesTestIv, AesTestKey);
            // printf("Initializing AES with IV : %X %X %X %X\r\n", AesTestIv[0],AesTestIv[1],AesTestIv[2],AesTestIv[3]);
            // printf("Initializing AES with KEY : %X %X %X %X %X %X %X %X\r\n", AesTestKey[0],AesTestKey[1],AesTestKey[2],AesTestKey[3],AesTestKey[4],AesTestKey[5],AesTestKey[6],AesTestKey[7]);
            
            // printf("cl_father = %x \r\n",cluster_father);
            // printf("misaligned end ? %d\r\n", misaligned_end);
            // printf("aligned_size = %d\r\n", aligned_size);
            // printf("size = %d\r\n", size);
            // printf("aligned_src = %x\r\n", aligned_src);
            // printf("updated_src = %x\r\n", updated_src);
            // printf("src = %x\r\n", src);
            // printf("dst = %x\r\n", dst);
            

            //effettuo il trasferimento con source e size aggiornati
            int buf = idma_issue_1d(aligned_src,(uint32_t) TCDM_BASE, aligned_size);
            wait_for_idma_eot(buf);

            // for(int i = 0; i < size / 4; i++){
            //   printf("src[%d] = %x, dst[%d] = %x\r\n",i,((uint32_t *)aligned_src)[i],i,tcdm[i*4]);
            // }

            uint32_t count = 0;
            uint32_t cur ;
            for (uint32_t i=0; i < (aligned_size/4); i+=4) {
                mmio_region_write32(aes, _aes_get_datainreg(0), tcdm[i*4]); 
                mmio_region_write32(aes, _aes_get_datainreg(1), tcdm[(i+1)*4]);
                mmio_region_write32(aes, _aes_get_datainreg(2), tcdm[(i+2)*4]);
                mmio_region_write32(aes, _aes_get_datainreg(3), tcdm[(i+3)*4]);
              
                while(!mmio_region_get_bit32(aes, AES_STATUS_REG_OFFSET, AES_STATUS_OUTPUT_VALID_BIT));
                for (size_t j = 0; j < 4; j++) {
                  tcdm[(j + count)*4] = mmio_region_read32(aes, AES_DATA_OUT_0_REG_OFFSET + j*4);
                  cur = tcdm[j + count];
                  //printf("CUR = %x \r\n",tcdm[(j + count)*4]);


                }
                  count += 4;

            }
            // printf("\r\n");

            int buff;

            buff = idma_issue_1d((uint32_t) updated_src, (uint32_t) dst, (size));

            wait_for_idma_eot(buff);
}

void issue_idma_2d_secure_emulated_ext_strided_dec(uint32_t src, uint32_t dst, uint32_t len, uint32_t d_stride, uint32_t reps){
    int id;
    printf("Starting 2d decrypt...\r\n");
    for (uint32_t i = 0; i < reps; i++) {


        issue_secure_1d_transfer(src + d_stride * i,dst + (i * d_stride),len,DECRYPTION,false);

        // printf("SRC [%x] %x, DST [%x] %x\r\n",src + d_stride * i, *((uint8_t *) (src + d_stride * i )), dst + (i * d_stride), *((uint8_t *) (dst + (i * d_stride))));

        // printf("DONE!  for i = %d Popping from hashmap...-> ",i);

        printf("Hashmap is now %d/%d, gonna pop %x\r\n",hashmap_get_count(),TABLE_SIZE,src + d_stride*i);


        hashmap_pop(src + d_stride*i);

        printf("Hashmap is now %d/%d\r\n",hashmap_get_count(),TABLE_SIZE);


        if(i + 1 < reps){
          printf("Poshing in hashmap %x\r\n",src + d_stride*(i+1));
          hashmap_push_random(src + d_stride*(i+1),src, AesTestIv, AesTestKey);
        }
        else{
          printf("Poshing in hashmap for next tile %x\r\n",src+len);
          hashmap_push_random(src + len,src, AesTestIv, AesTestKey);
        }


    }
}










