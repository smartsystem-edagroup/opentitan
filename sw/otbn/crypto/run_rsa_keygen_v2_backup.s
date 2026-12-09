/* Copyright lowRISC contributors. */
/* Licensed under the Apache License, Version 2.0, see LICENSE for details. */
/* SPDX-License-Identifier: Apache-2.0 */

.section .text.start
.globl start
start:
  /* Read mode, then tail-call either rsa_encrypt or rsa_decrypt */
  la    x2, mode
  lw    x2, 0(x2)

  li    x3, 1
  beq   x2, x3, write_f

  li    x3, 2
  beq   x2, x3, write_o
  

  /* Mode is neither 1 (= encrypt) nor 2 (= decrypt). Fail. */
  unimp

.text
write_f:
  jal      x1, uno_work_buf
  jal      x1, cp_work_buf
  ecall

write_o:
  jal      x1, due_work_buf
  jal      x1, cp_work_buf
  ecall

zero_work_buf:
  la     x3, work_buf
  bn.xor w0, w0, w0
  /* The buffer is 512 bytes long, which needs sixteen 256b words. */
  loopi 16, 1
    bn.sid x0, 0(x3++)
  ret

zero_out:
  la     x3, inout
  bn.xor w0, w0, w0
  bn.addi w0, w0, 1
  /* The buffer is 512 bytes long, which needs sixteen 256b words. */
  loopi 16, 1
    bn.sid x0, 0(x3++)
  ret

uno_work_buf:
  la     x3, work_buf      /* Carica l'indirizzo di work_buf in x3 */
  bn.xor w1, w1, w1         /* scrivo 0 in w1 */
  bn.addi w1, w1, 1         /* w1=w1+1 */
  li     x4, 1             /* indice del wr1 */
  /* Il buffer è lungo 512 byte, che richiede sedici parole da 256b (32byte). */
  loopi  16, 1
    bn.sid x4, 0(x3++)     /* Scrive il valore di x4 (1) all'indirizzo puntato da x3 e incrementa x3 */
  ret 

due_work_buf:
  la     x3, work_buf      /* Carica l'indirizzo di work_buf in x3 */
  bn.xor w2, w2, w2         /* scrivo 0 in w1 */
  bn.addi w2, w2, 2         /* w1=w1+1 */
  li     x4, 2             /* indice del wr1 */
  /* Il buffer è lungo 512 byte, che richiede sedici parole da 256b (32byte). */
  loopi  16, 1
    bn.sid x4, 0(x3++)     /* Scrive il valore di x4 (1) all'indirizzo puntato da x3 e incrementa x3 */
  ret 

cp_work_buf:
  la  x3, work_buf
  la  x4, inout
  /* The buffers are 512 bytes long, which we can load/store with
     sixteen 256b words. */
  loopi 16, 2
    bn.lid x0, 0(x3++)
    bn.sid x0, 0(x4++)
  ret

.data
/*
The structure of the 256b below are mandated by the calling convention of the
RSA library.
*/

/* Mode (1 = encrypt; 2 = decrypt) */
.globl mode
mode:
  .word 0x00000000

/* pointer to base bignum buffer (dptr_in) */
dptr_in:
  .word inout

/* pointer to out buffer (dptr_out) */
dptr_out:
  .word work_buf

/* input/output data */
.balign 32
.globl inout
inout:
  .zero 512

.section .scratchpad

/* working data */
.balign 32
work_buf:
  .zero 512