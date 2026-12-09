/* Copyright lowRISC contributors. */
/* Licensed under the Apache License, Version 2.0, see LICENSE for details. */
/* SPDX-License-Identifier: Apache-2.0 */

.equ MODE_GEN_RSA_2048, 0x137

/**
 * Make the mode constants visible to Ibex.
 */
.globl MODE_GEN_RSA_2048

/* ---------------- CUST GLOB  ---------------- */

.equ FG0,          0x7c0  

/* ---------------- START  ---------------- */

.section .text.start
.globl start
start:
  /* Init all-zero register. */
  bn.xor  w31, w31, w31

  /* Read the mode and tail-call the requested operation. */
  la      x2, mode
  lw      x2, 0(x2)

  addi    x3, x0, MODE_GEN_RSA_2048
  beq     x2, x3, rsa_keygen_2048

unimp

/* ---------------- TEXT  ---------------- */

.text
rsa_keygen_2048:
  /* Set the number of limbs for the primes (2048 / 2 / 256). */
  li      x30, 4

  /* Generate a key (results in dmem[rsa_n] and dmem[rsa_d]). */
  jal     x1, rsa_keygen 

  ecall

rsa_keygen:
  /* Compute (<# of limbs> - 1), a helpful constant for later computations.
       x31 <= x30 - 1 */
  addi     x2, x0, 1
  sub      x31, x30, x2

  /* Initialize wide-register pointers.
       x20 <= 20
       x21 <= 21 */
  li       x20, 20
  li       x21, 21

  /* Generate the first prime, p.
       dmem[rsa_p..rsa_p+(plen*32)] <= p */
  jal      x1, generate_p


/* ---------------- GENERATE P  ---------------- */

generate_p:
  /* Compute nlen, the bit-length of the RSA modulus based on the number of
     limbs for p.
       x4 <= n << 9 = plen*256*2 = nlen */
  slli     x4, x30, 9

  /* Initialize counter for # of attempts.
       x4 <= (x4 << 2) + x4 = 5*nlen */
  slli     x5, x4, 2
  add      x4, x4, x5

_generate_p_retry:
  /* Check if the attempt counter is nonzero. Otherwise, trigger an error that
     immediately aborts the OTBN program. */
  bne      x4, x0, _generate_p_counter_nonzero
  unimp

_generate_p_counter_nonzero:

  /* Decrement attempt counter. */
  addi     x5, x0, 1
  sub      x4, x4, x5

  /* Generate a new random value for p.
       dmem[rsa_p] <= <random plen*256-bit odd value> */
  la       x16, rsa_p
  jal      x1, generate_prime_candidate

  /* Check if the random value is acceptable for p.
       w24 <= 2^256-1 if the p value is OK, otherwise 0 */
  jal      x1, check_p

  /* Compare the result of the check to the "check passed" all-1s value.
       FG0.Z <= (w24 == 2^256-1) */
  bn.not   w20, w31
  bn.cmp   w20, w24

  /* Get the FG0.Z flag into a register.
       x2 <= (CSRs[FG0] >> 3) & 1 = FG0.Z */
  csrrs    x2, FG0, x0
  srli     x2, x2, 3
  andi     x2, x2, 1

  /* If the flag is set, then the check passed. Otherwise, retry.*/
  beq      x2, x0, _generate_p_retry

  /* If we get here, the check succeeded and p is OK. */
  ret

/* ---------------- GENERATE PRIME  ---------------- */

generate_prime_candidate:
  /* Generate random 256-bit limbs.
       dmem[x16..x16+(plen*32)] <= RND(n*32) ^ URND(n*32)  */
  addi     x2, x16, 0
  loop     x30, 4
    /* w20 <= RND() */
    bn.wsrr  w20, 0x1
    /* w21 <= URND() */
    bn.wsrr  w21, 0x2
    /* w20 <= w20 ^ w21 */
    bn.xor   w20, w20, w21
    /* dmem[x2] <= w20 */
    bn.sid   x20, 0(x2++)

  /* Fix the lowest 3 bits to 1 so the number is always 7 mod 8.
       dmem[x16] <= dmem[x16] | 7 */
  bn.lid   x20, 0(x16)
  bn.addi  w21, w31, 7
  bn.or    w20, w20, w21
  bn.sid   x20, 0(x16)

  /* Get a pointer to the last limb.
       x2 <= x16 + ((n-1) << 5) = x16 + (n-1)*32 */
  slli     x3, x31, 5
  add      x2, x16, x3

  /* Fix the highest 2 bits to 1.
       dmem[x2] <= dmem[x2] | (3 << 6) << 248 = dmem[x2] | 3 << 254 */
  bn.lid   x20, 0(x2)
  bn.addi  w21, w31, 192
  bn.or    w20, w20, w21 << 248
  bn.sid   x20, 0(x2)

  ret
  
/* ---------------- MY FUNCTIONS  ---------------- */

set_n_ones:
  la     x3, rsa_n
  bn.xor w0, w0, w0
  bn.not   w0, w0
  /* The buffer is 512 bytes long, which needs sixteen 256b words. */
  loopi 16, 1
    bn.sid x0, 0(x3++)
    
  ecall                    

/* ------------------------------------------------ */

/* ---------------- DATA  ---------------- */

.data

/* Operational mode. */
.globl mode
.balign 4
mode:
.zero 4

/* RSA modulus n = p*q (up to 4096 bits). */
.balign 32
.globl rsa_n
rsa_n:
.zero 512

/* RSA private exponent d (up to 4096 bits). */
.balign 32
.globl rsa_d
rsa_d:
.zero 512

/* Secret RSA `p` parameter (prime). Up to 2048 bits. */
.globl rsa_p
rsa_p:
.zero 256