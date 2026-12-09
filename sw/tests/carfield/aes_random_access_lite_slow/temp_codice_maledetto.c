          /*

            Trasferimento 2d sicuro. Non so quante alternative abbiamo, ma visto che in entrambi i casi i trasferimenti 2d 
            sono per trasferire tile di output, per ora assumo che sia un'operazione apposita solo verso l'esterno -> Solo cifratura 2d 
            Prima strategia : siccome i tile sono pensati per stare nella dimensione di l1 (che abbiamo abbassato per matchare OT) pensavo 
            di conservare l'intero tile in modo contiguo in memoria, per poi cifrarlo e mandarlo dove serve. 
            Questo è stato fatto riservando quando necessario lo spazio per la matrice a fine della tcdm, assumendo che venga fatto un solo trasferimento alla volta 2d.
            Una volta che tutta la matrice è in memoria -> cifratura e send a destinazion
            Per ora cerco di farlo funzionare usando come buffer temporaneo memoria in l3
          
          */

          printf("2D SICURO\r\n");

          

          printf("current transfer id = %x cl_task->id = %x\r\n",buffer2d.transfer_id,cl_task->transfer_id);
          if(buffer2d.transfer_id != cl_task->transfer_id){
              printf("2D BUFFER INIT!!!!!!!!!!! \r\n");
              printf("repetitions: %d\r\n", cl_task->repetitions);
              printf("stride: %d\r\n", cl_task->dst_stride);

              buffer2d.size_total = (uint32_t) cl_task->dst_stride * cl_task->repetitions;

              printf("size_total: %d\r\n", buffer2d.size_total);            
              buffer2d.size_partial = (uint32_t) 0;
              buffer2d.transfer_id = (uint32_t) cl_task->transfer_id;
              //buffer2d.start = (uint32_t *) (0xFFF07800 - buffer2d.size_total); 
              buffer2d.start = (uint32_t ) (0x80020000); 

              buffer2d.dst = (uint32_t) cl_task->dst;
              printf("COMPUTING 2D BUFFER START @ %x\r\n", buffer2d.start);
              printf("STARTING 2D BUFFER @ %x\r\n", buffer2d.start);

            //    printf("VS CLUSTER:\r\n\r\n");
            //     for(int i = 0; i < buffer2d.size_total/4 ; i++){
            //   printf("%x ",((uint32_t *)cl_task->src)[i]);
            //   if(i != 0 && i % 16 == 0){
            //     printf("\r\n");
            //   }
            // }




          }else{
              printf("Size 1d : %d\r\n",cl_task->size_1d);
              printf("repetitions: %d\r\n", cl_task->repetitions);
              printf("stride: %d\r\n", cl_task->dst_stride);
              printf("buffer2d start = %x\r\n",buffer2d.start);
              printf("buffer2d.dst  = %x\r\n",buffer2d.dst);
              printf("PARTIAL SIZE %d\r\n",buffer2d.size_partial);
          }


          // for(int i = 0; i < cl_task->size_1d * cl_task->repetitions ; i++){
          //   printf("DEC[%d] = %d",i,((uint8_t *)cl_task->src)[i]);
          //   if(i != 0 && (i+1)%4 == 0){
          //     printf("\r\n");
          //   }
          // }

          uint32_t cur2 = 0;
          printf("Moving data @ %x\r\n",buffer2d.start);

          printf("TILE\r\n");

          for(int i = 0; i < cl_task->repetitions ; i++){
            for(int j = 0 ; j < cl_task->size_1d; j++){
              printf("SRC[%d] = %x \t",i * cl_task->size_1d +j, ((uint8_t *)cl_task->src)[i * cl_task->size_1d + j]);
            }
            printf("\r\n");
          }

          issue_idma_2d_emulated_ext_strided((uint32_t) cl_task->src, 
                    (uint32_t) cl_task->dst, 
                    (uint32_t) cl_task->size_1d, 
                    (uint32_t) cl_task->dst_stride, 
                    (uint32_t) cl_task->repetitions);

          printf("TILE AFTER ISSUE IN BUFFER2D\r\n");


          // for(int i = 0; i < cl_task->repetitions ; i++){
          //   for(int j = 0 ; j < cl_task->size_1d; j++){
          //     printf("SRC[%d] = %x \t",i * cl_task->size_1d +j, ((uint8_t *)buffer2d.start)[i * cl_task->size_1d + j]);
          //   }
          //   printf("\r\n");
          // }
          

                  
          buffer2d.start += (uint32_t) cl_task->size_1d;  //!!!!!!!!!!!!!!!!!!!!! COLPEVOLEEEEEEEEEEE AAAAAAAAAARGH
                                              //buffer2d.start era dichiarato come uint32_t * nella struct, quindi fare += cl_task->size_1d lo portava avanti di n*4 bytes AAAAAAAAAAAAAAAAAAA
          buffer2d.size_partial += cl_task->size_1d * cl_task->repetitions;

          if(buffer2d.size_total == buffer2d.size_partial){

            //buffer2d.start = (uint32_t) 0x80020000;

          //     printf("VS TCDM AFTERRRRRRRR:\r\n\r\n");
          //     for(int i = 0; i < buffer2d.size_total/4 ; i++){
          //       cur2 = buffer2d.start[i];
          //       printf("%x \t",buffer2d.start[i*4]);
          //       if(i != 0 && i % 16 == 0){
          //         printf("\r\n");
          //       }
          // }



            printf("2D TRANSFER END, STARTING ENCRYPTION...\r\n");
            //CIFRA/DECIFRA e TRASFERISCI IN DST (cluster/l2)
            AesTestIv[0]= 0x0;
            AesTestIv[1]= 0x0;
            AesTestIv[2]= 0x0;
            AesTestIv[3]= 0xCACACACA;

            aes_init(AesTestIv);

            //uint32_t volatile * start_addr = (uint32_t *) (0xFFF07800 - buffer2d.size_total);
            uint32_t volatile * start_addr = (uint32_t *) (0x80020000); 

            printf("MATRICE COMPLETA LESGO\r\n");
            int rows = cl_task->repetitions;
            int columns = (buffer2d.size_total) / cl_task->repetitions;
            printf("Rows = %d, Coolumns = %d\r\n",rows,columns);
            // uint32_t cur22=0;
              for(int i = 0; i < rows; i++){
                for(int j = 0; j < columns; j++){
                  // cur22 = start_addr[((i*rows)+j)];
                  printf("MAT[%d] = %x\t",i*columns + j,((uint8_t *)start_addr)[((i*columns)+j)]);

                }
                printf("\r\n");
              }
            
            // printf("Plaintext payload\r\n");
            // asm volatile("fence rw,rw" ::: "memory");
            // for(int i = 0; i < buffer2d.size_total/4 ; i++){
            //   cur2 = start_addr[i];
            //   printf("%x - %x  ",start_addr[i*4], cur2);
            //   if(i != 0 && i % 16 == 0){
            //     printf("\r\n");
            //   }
            // }
          
            // printf("STARTING AES OPERATIONS @ %x\r\n", start_addr);
            // uint32_t count = 0;
            // uint32_t cur;

            // for (uint32_t i=0; i < (buffer2d.size_total/4); i+=4) {

            //   // // printf("ENCRYPTING PAYLOAD: %x %x %x %x \r\n", start_addr[i*4], start_addr[(i+1)*4], start_addr[(i+2)*4], start_addr[(i+3)*4]);
            //   // mmio_region_write32(aes, _aes_get_datainreg(0), start_addr[i*4]);
            //   // mmio_region_write32(aes, _aes_get_datainreg(1), start_addr[(i+1)*4]);
            //   // mmio_region_write32(aes, _aes_get_datainreg(2), start_addr[(i+2)*4]);
            //   // mmio_region_write32(aes, _aes_get_datainreg(3), start_addr[(i+3)*4]);

            //   //L1 version, just for the sake of trying without that faulty tcdm
            //   printf("ENCRYPTING PAYLOAD: %x %x %x %x \r\n", start_addr[i], start_addr[(i+1)], start_addr[(i+2)], start_addr[(i+3)]);
            //   mmio_region_write32(aes, _aes_get_datainreg(0), start_addr[i]);
            //   mmio_region_write32(aes, _aes_get_datainreg(1), start_addr[(i+1)]);
            //   mmio_region_write32(aes, _aes_get_datainreg(2), start_addr[(i+2)]);
            //   mmio_region_write32(aes, _aes_get_datainreg(3), start_addr[(i+3)]);

            
            //   while(!mmio_region_get_bit32(aes, AES_STATUS_REG_OFFSET, AES_STATUS_OUTPUT_VALID_BIT));
            //   for (size_t j = 0; j < 4; j++) {
            //     tcdm[(j + count)*4] = mmio_region_read32(aes, AES_DATA_OUT_0_REG_OFFSET + j*4);
            //     cur = tcdm[j + count];
            //     printf("CUR: %x\r\n", tcdm[(j + count)*4]);

            //   }
            //     count += 4;
            // }

            // printf("Encrypted payload\r\n");

            // for(int i = 0; i < buffer2d.size_total/4 ; i++){
            //   printf("%x, ",tcdm[i*4]);
            //   if(i != 0 && i % 16 == 0){
            //     printf("\r\n");
            //   }
            // }

            printf("DONE ENCRYPTING, MOVING DATA @ %x\r\n",buffer2d.dst);

            // next = idma_issue_1d((uint32_t) TCDM_BASE, (uint32_t) buffer2d.dst, (uint32_t) buffer2d.size_total);
            // next = idma_issue_1d((uint32_t) start_addr, (uint32_t) buffer2d.dst, (uint32_t) buffer2d.size_total);
            
            //next = idma_issue_1d((uint32_t) (uint32_t *) (0x80020000 - buffer2d.size_total), (uint32_t) buffer2d.dst, (uint32_t) buffer2d.size_total);
            //wait_for_idma_eot(next);          

            // for(int i = 0; i < buffer2d.size_total ; i++){
            //   printf("ENC[%d] = %d",i,((uint8_t *)buffer2d.dst)[i]);
            //   if(i != 0 && (i+1)%4 == 0){
            //     printf("\r\n");
            //   }
            // }

            buffer2d.size_total = 0;
            buffer2d.transfer_id = 0;
            buffer2d.start = 0;
            buffer2d.size_partial = 0;
            buffer2d.dst = 0;