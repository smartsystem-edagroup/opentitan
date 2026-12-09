#ifndef CAR_LIB_MBOX_H
#define CAR_LIB_MBOX_H

#include <stdint.h>
#include "sw/device/silicon_creator/rom/string_lib.h"

#define CAR_MBOX_BASE_ADDR  0x40000000
#define MBOX_CAR_INT_SND_STAT(id)   (CAR_MBOX_BASE_ADDR + 0x00 + (id * 0x100))
#define MBOX_CAR_INT_SND_SET(id)    (CAR_MBOX_BASE_ADDR + 0x04 + (id * 0x100))
#define MBOX_CAR_INT_SND_CLR(id)    (CAR_MBOX_BASE_ADDR + 0x08 + (id * 0x100))
#define MBOX_CAR_INT_SND_EN(id)     (CAR_MBOX_BASE_ADDR + 0x0C + (id * 0x100))
#define MBOX_CAR_INT_RCV_STAT(id)   (CAR_MBOX_BASE_ADDR + 0x40 + (id * 0x100))
#define MBOX_CAR_INT_RCV_SET(id)    (CAR_MBOX_BASE_ADDR + 0x44 + (id * 0x100))
#define MBOX_CAR_INT_RCV_CLR(id)    (CAR_MBOX_BASE_ADDR + 0x48 + (id * 0x100))
#define MBOX_CAR_INT_RCV_EN(id)     (CAR_MBOX_BASE_ADDR + 0x4C + (id * 0x100))
#define MBOX_CAR_LETTER0(id)        (CAR_MBOX_BASE_ADDR + 0x80 + (id * 0x100))
#define MBOX_CAR_LETTER1(id)        (CAR_MBOX_BASE_ADDR + 0x84 + (id * 0x100))

#include <stdint.h>

static void mailbox_dump(uint32_t id)
{
    uint32_t val;

    printf("=== MAILBOX %d ===\r\n", (unsigned long)id);

    // --- SND ---
    asm volatile("lw %0, 0(%1)"
                 : "=r"(val)
                 : "r"((uintptr_t)MBOX_CAR_INT_SND_STAT(id))
                 : "memory");
    printf("SND_STAT : %d\r\n", val);

    asm volatile("lw %0, 0(%1)"
                 : "=r"(val)
                 : "r"((uintptr_t)MBOX_CAR_INT_SND_SET(id))
                 : "memory");
    printf("SND_SET  : %d\r\n", val);

    asm volatile("lw %0, 0(%1)"
                 : "=r"(val)
                 : "r"((uintptr_t)MBOX_CAR_INT_SND_CLR(id))
                 : "memory");
    printf("SND_CLR  : %d\r\n", val);

    asm volatile("lw %0, 0(%1)"
                 : "=r"(val)
                 : "r"((uintptr_t)MBOX_CAR_INT_SND_EN(id))
                 : "memory");
    printf("SND_EN   : %d\r\n", val);

    // --- RCV ---
    asm volatile("lw %0, 0(%1)"
                 : "=r"(val)
                 : "r"((uintptr_t)MBOX_CAR_INT_RCV_STAT(id))
                 : "memory");
    printf("RCV_STAT : %d\r\n", val);

    asm volatile("lw %0, 0(%1)"
                 : "=r"(val)
                 : "r"((uintptr_t)MBOX_CAR_INT_RCV_SET(id))
                 : "memory");
    printf("RCV_SET  : %d\r\n", val);

    asm volatile("lw %0, 0(%1)"
                 : "=r"(val)
                 : "r"((uintptr_t)MBOX_CAR_INT_RCV_CLR(id))
                 : "memory");
    printf("RCV_CLR  : %d\r\n", val);

    asm volatile("lw %0, 0(%1)"
                 : "=r"(val)
                 : "r"((uintptr_t)MBOX_CAR_INT_RCV_EN(id))
                 : "memory");
    printf("RCV_EN   : %d\r\n", val);

    // --- LETTERS ---
    asm volatile("lw %0, 0(%1)"
                 : "=r"(val)
                 : "r"((uintptr_t)MBOX_CAR_LETTER0(id))
                 : "memory");
    printf("LETTER0  : %d\r\n", val);

    asm volatile("lw %0, 0(%1)"
                 : "=r"(val)
                 : "r"((uintptr_t)MBOX_CAR_LETTER1(id))
                 : "memory");
    printf("LETTER1  : %d\r\n", val);

    printf("\r\n");
}


void mb_write(uint32_t val, uintptr_t addr) {
    asm volatile("sw %0, 0(%1)" : : "r"(val), "r"((volatile uint32_t*)addr) : "memory");
}

uint32_t mb_read(const uintptr_t addr)
{
    uint32_t val;
    asm volatile("lw %0, 0(%1)" : "=r"(val) : "r"((const volatile uint32_t*)addr) : "memory");
    return val;
}
// Old mailbox send function, I feel like it does not respect the documentation...

// inline void mailbox_send(uint32_t id, uint32_t letter0, uint32_t letter1) {
//     mb_write(letter0, MBOX_CAR_LETTER0(id));
//     mb_write(letter1, MBOX_CAR_LETTER1(id));
//     mb_write(1, MBOX_CAR_INT_SND_SET(id));
//     mb_write(1, MBOX_CAR_INT_SND_EN(id));
// }


void mailbox_send(uint32_t id, uint32_t letter0, uint32_t letter1) {
    mb_write(letter0, MBOX_CAR_LETTER0(id));
    mb_write(letter1, MBOX_CAR_LETTER1(id));
    mb_write(1, MBOX_CAR_INT_RCV_SET(id));
}

void mailbox_enable(uint32_t id){
    mb_write(1,MBOX_CAR_INT_RCV_EN(id));
}

unsigned int mailbox_generated_irq(uint32_t id){
    mailbox_dump(id);
    return mb_read(MBOX_CAR_INT_RCV_STAT(id));
}


void mailbox_read(uint32_t id, volatile uint32_t* letter0, volatile uint32_t* letter1) {
    *letter0 = mb_read(MBOX_CAR_LETTER0(id));
    *letter1 = mb_read(MBOX_CAR_LETTER1(id));
}

void mailbox_clear(uint32_t id) {
    mb_write(0, MBOX_CAR_LETTER0(id));
    mb_write(0, MBOX_CAR_LETTER1(id));
    mb_write(1, MBOX_CAR_INT_RCV_CLR(id));
    mb_write(0, MBOX_CAR_INT_RCV_EN(id));
    mb_write(1, MBOX_CAR_INT_SND_CLR(id));
    mb_write(0, MBOX_CAR_INT_SND_EN(id));
    
}


#define HOST_TO_CLUSTER_MBOX    6
#define CLUSTER_TO_HOST_MBOX    2//15

#define CLUSTER_MBOX_EVT        22
#define HOST_MBOX_IRQ           58


#endif