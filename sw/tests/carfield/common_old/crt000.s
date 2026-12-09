# Copyright lowRISC contributors.
# Licensed under the Apache License, Version 2.0, see LICENSE for details.
# SPDX-License-Identifier: Apache-2.0

.section .text

default_exc_handler:
  jal x0, sleep_loop // exc handler

reset_handler:
  /* set all registers to zero */
  mv  x1, x0
  mv  x2, x1
  mv  x3, x1
  mv  x4, x1
  mv  x5, x1
  mv  x6, x1
  mv  x7, x1
  mv  x8, x1
  mv  x9, x1
  mv x10, x1
  mv x11, x1
  mv x12, x1
  mv x13, x1
  mv x14, x1
  mv x15, x1
  mv x16, x1
  mv x17, x1
  mv x18, x1
  mv x19, x1
  mv x20, x1
  mv x21, x1
  mv x22, x1
  mv x23, x1
  mv x24, x1
  mv x25, x1
  mv x26, x1
  mv x27, x1
  mv x28, x1
  mv x29, x1
  mv x30, x1
  mv x31, x1

  /* stack initialization */
  la   x2, _stack_start

_start:
  .global _start

  /* clear BSS */
  la x26, _bss_start
  la x27, _bss_end
  bge x26, x27, zero_loop_end

zero_loop:
  sw x0, 0(x26)
  addi x26, x26, 4
  ble x26, x27, zero_loop
zero_loop_end:

main_entry:
  /* jump to main program entry point (argc = argv = 0) */
  addi x10, x0, 0
  addi x11, x0, 0
  jal x1, main

sleep_loop:
  wfi
  j sleep_loop


/* =================================================== [ IRQ WRAPPERS ] === */
/* Wrapper per Machine External Interrupt (MEI).
 * Chiama external_irq_handler_c() e torna con mret.
 */
  .align 4
  .global external_irq_wrapper
external_irq_wrapper:
  /* Alloca stack frame */
  addi sp, sp, -80

  /* Salva registri (conservative) */
  sw   ra,  0(sp)
  sw   gp,  4(sp)
  sw   tp,  8(sp)
  sw   t0, 12(sp)
  sw   t1, 16(sp)
  sw   t2, 20(sp)
  sw   a0, 24(sp)
  sw   a1, 28(sp)
  sw   a2, 32(sp)
  sw   a3, 36(sp)
  sw   a4, 40(sp)
  sw   a5, 44(sp)
  sw   a6, 48(sp)
  sw   a7, 52(sp)
  sw   t3, 56(sp)
  sw   t4, 60(sp)
  sw   t5, 64(sp)
  sw   t6, 68(sp)

  /* Chiama handler C */
  call external_irq_handler_c

  /* Ripristina */
  lw   ra,  0(sp)
  lw   gp,  4(sp)
  lw   tp,  8(sp)
  lw   t0, 12(sp)
  lw   t1, 16(sp)
  lw   t2, 20(sp)
  lw   a0, 24(sp)
  lw   a1, 28(sp)
  lw   a2, 32(sp)
  lw   a3, 36(sp)
  lw   a4, 40(sp)
  lw   a5, 44(sp)
  lw   a6, 48(sp)
  lw   a7, 52(sp)
  lw   t3, 56(sp)
  lw   t4, 60(sp)
  lw   t5, 64(sp)
  lw   t6, 68(sp)

  addi sp, sp, 80

  /* Ritorno dalla trap */
  mret


/* =================================================== [ exceptions ] === */
/* This section has to be down here, since we have to disable rvc for it  */

  .section .vectors, "ax"
  .option norvc;

  .org 0x00
  .rept 10
  jal x0, default_exc_handler
  .endr

  jal x0, default_exc_handler

  /* QUI: machine external interrupt vector -> wrapper */
  jal x0, external_irq_wrapper

  .org 0x30
  .rept 18
  jal x0, default_exc_handler
  .endr
  jal x0, default_exc_handler
  jal x0, default_exc_handler

  /* reset vector */
  .org 0x80
  jal x0, reset_handler