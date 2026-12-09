/* Copyright lowRISC contributors. */
/* Licensed under the Apache License, Version 2.0, see LICENSE for details. */
/* SPDX-License-Identifier: Apache-2.0 */

.section .text.start
.globl start
start:
  la    x2, mode
  lw    x2, 0(x2)

  li    x3, 1
  beq   x2, x3, pluto

  li    x3, 2
  beq   x2, x3, pippo

  unimp

.text
pippo:
  beq x0, x0, pippo
  ret

pluto:
  la x3, inout
  bn.xor w0, w0, w0
  bn.not w0, w0 
  loopi 2, 1
    bn.sid x0, 0(x3++)
  ret

.data
/* Mode (1 = encrypt; 2 = decrypt) */
.globl mode
mode:
  .word 0x00000000

/* pointer to base bignum buffer (dptr_in) */
.balign 32
.globl inout
inout:
  .zero 64

