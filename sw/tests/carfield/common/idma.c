#include "idma.h"
#include "sw/device/silicon_creator/rom/uart.h"
#include "sw/device/silicon_creator/rom/string_lib.h"

int dma_wait_timeout(uint32_t id,uint32_t timeout){
    volatile uint32_t *done = (volatile uint32_t *)(IDMA_BASE + IDMA_DONE_ID_BASE);
    uint32_t spins = 0;
    while ((int32_t)(*done - id) < 0) {
        if (++spins >= timeout) return 1;   // timeout
    }
    return 0;
}

void wait_for_idma_eot(int next_id){
    volatile uint32_t *ptr;
    ptr = (uint32_t *) (IDMA_BASE + IDMA_DONE_ID_BASE) ;
    while(*ptr < next_id)
      asm volatile("nop");
}

inline uint32_t idma_issue_1d(uint32_t src, uint32_t dst, uint32_t len)
{
    *(volatile uint32_t *)(IDMA_BASE + IDMA_SRC_ADDR_LOW) = src;
    *(volatile uint32_t *)(IDMA_BASE + IDMA_DST_ADDR_LOW) = dst;
    *(volatile uint32_t *)(IDMA_BASE + IDMA_LENGTH_LOW)   = len;
    *(volatile uint32_t *)(IDMA_BASE + IDMA_CONF)         = (0x3u << 10);
    //*(volatile uint32_t *)(IDMA_BASE + IDMA_CONF)         = 0xE;
    *(volatile uint32_t *)(IDMA_BASE + IDMA_REPS_2_LOW)   = 1;
    //*(volatile uint32_t *)(IDMA_BASE + IDMA_REPS_2_LOW)   = 0;

    return     *(volatile uint32_t *)(IDMA_BASE + IDMA_NEXT_ID_BASE);
}


// void issue_idma_2d_emulated_ext_strided(uint32_t src, uint32_t dst, uint32_t len, uint32_t d_stride, uint32_t reps) {
//     int id;
//     uint32_t id_to_wait;
//     for (uint32_t i = 0; i < reps; i++) {
        

//         id = idma_issue_1d(src + len * i,dst + (i * d_stride),len); 
//         //id = idma_issue_1d(src + d_stride * i,dst + (i * d_stride),len); 

//         printf("SRC [%x] %x, DST [%x] %x\r\n",src + len * i, *((uint8_t *) (src + len * i )), dst + (i * d_stride), *((uint8_t *) (dst + (i * d_stride))));
//         if(i > 0){
//           wait_for_idma_eot(id_to_wait);
//         }

//         id_to_wait = id;

//     }
//     wait_for_idma_eot(id_to_wait);
// }




void issue_idma_2d_emulated_ext_strided(uint32_t src, uint32_t dst, uint32_t len, uint32_t d_stride, uint32_t reps) {
    int id;
    for (uint32_t i = 0; i < reps; i++) {
        // printf("SRC = %x, DST = %x\r\n",src + len * i,dst + (i * d_stride));

        // printf("BEFORE 1D TRANSFER\r\n");

        // for(int j = 0; j < len / 4 ; j++){
        //     // printf("src = %x, dst = %x ---> SRC[%d] = %x, DST[%d] = %x\r\n",&((uint32_t *)src +(len/4) * i)[j],&((uint32_t *)dst + (i * (d_stride)))[j*4],j,((uint32_t *)src +(len/4) * i)[j],j,((uint32_t *)dst + (i * (d_stride)))[j*4]);
        //     printf("src = %x, dst = %x ---> SRC[%d] = %x, DST[%d] = %x\r\n",&((uint32_t *)(src + len  * i))[j],&((uint32_t *)(dst + (i * (d_stride))))[j],j,((uint32_t *)(src + len  * i))[j],j,((uint32_t *) (dst + (i * (d_stride))))[j]);

        // }




        id = idma_issue_1d(src + len * i,dst + (i * d_stride),len); 

        wait_for_idma_eot(id);

        // printf("SRC [%x] %x, DST [%x] %x\r\n",src + len * i, *((uint8_t *) (src + len * i )), dst + (i * d_stride), *((uint8_t *) (dst + (i * d_stride))));


        // printf("AFTER 1D TRANSFER\r\n");

        // for(int j = 0; j < len / 4 ; j++){
        //     // printf("src = %x, dst = %x ---> SRC[%d] = %x, DST[%d] = %x\r\n",&((uint32_t *)src +(len/4) * i)[j],&((uint32_t *)dst + (i * (d_stride)))[j*4],j,((uint32_t *)src +(len/4) * i)[j],j,((uint32_t *)dst + (i * (d_stride)))[j*4]);
        //     printf("src = %x, dst = %x ---> SRC[%d] = %x, DST[%d] = %x\r\n",&((uint32_t *)(src + len * i))[j],&((uint32_t *) (dst + (i * (d_stride))))[j],j,((uint32_t *)(src + len * i))[j],j,((uint32_t *) (dst + (i * (d_stride))))[j]);
        // }

        //  printf("\r\n\r\n");

    }
}

void issue_idma_2d_emulated_strided(uint32_t src, uint32_t dst, uint32_t len,uint32_t s_stride, uint32_t d_stride, uint32_t reps){
    int id;
    for (uint32_t i = 0; i < reps; i++) {
        // printf("SRC = %x, DST = %x\r\n",src + len * i,dst + (i * d_stride));

        // printf("BEFORE 1D TRANSFER\r\n");

        // for(int j = 0; j < len / 4 ; j++){
        //     // printf("src = %x, dst = %x ---> SRC[%d] = %x, DST[%d] = %x\r\n",&((uint32_t *)src +(len/4) * i)[j],&((uint32_t *)dst + (i * (d_stride)))[j*4],j,((uint32_t *)src +(len/4) * i)[j],j,((uint32_t *)dst + (i * (d_stride)))[j*4]);
        //     printf("src = %x, dst = %x ---> SRC[%d] = %x, DST[%d] = %x\r\n",&((uint32_t *)(src + len  * i))[j],&((uint32_t *)(dst + (i * (d_stride))))[j],j,((uint32_t *)(src + len  * i))[j],j,((uint32_t *) (dst + (i * (d_stride))))[j]);

        // }




        id = idma_issue_1d(src + (s_stride*i),dst + (i * d_stride),len); 

        wait_for_idma_eot(id);

        // printf("SRC [%x] %x, DST [%x] %x\r\n",src + len * i, *((uint8_t *) (src + len * i )), dst + (i * d_stride), *((uint8_t *) (dst + (i * d_stride))));


        // printf("AFTER 1D TRANSFER\r\n");

        // for(int j = 0; j < len / 4 ; j++){
        //     // printf("src = %x, dst = %x ---> SRC[%d] = %x, DST[%d] = %x\r\n",&((uint32_t *)src +(len/4) * i)[j],&((uint32_t *)dst + (i * (d_stride)))[j*4],j,((uint32_t *)src +(len/4) * i)[j],j,((uint32_t *)dst + (i * (d_stride)))[j*4]);
        //     printf("src = %x, dst = %x ---> SRC[%d] = %x, DST[%d] = %x\r\n",&((uint32_t *)(src + len * i))[j],&((uint32_t *) (dst + (i * (d_stride))))[j],j,((uint32_t *)(src + len * i))[j],j,((uint32_t *) (dst + (i * (d_stride))))[j]);
        // }

        //  printf("\r\n\r\n");

    }
}





