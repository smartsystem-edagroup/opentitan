# Copyright lowRISC contributors.
# Licensed under the Apache License, Version 2.0, see LICENSE for details.
# SPDX-License-Identifier: Apache-2.0

load("//rules:otbn.bzl", "otbn_binary", "otbn_library")

package(default_visibility = ["//visibility:public"])

otbn_library(
    name = "p256_base",
    srcs = [
        "p256_base_cust.s",
    ],
)
otbn_library(
    name = "p256_isoncurve",
    srcs = [
        "p256_isoncurve_cust.s",
    ],
)
otbn_library(
    name = "p256_shared_key",
    srcs = [
        "p256_shared_key_cust.s",
    ],
)
otbn_binary(
    name = "p256_ecdh",
    srcs = [
        "p256_ecdh_cust.s",
    ],
    deps = [
        ":p256_base",
        ":p256_isoncurve",
        ":p256_shared_key",
    ],
)

otbn_library(
    name = "div",
    srcs = [
        "div.s",
    ],
)

otbn_library(
    name = "gcd",
    srcs = [
        "gcd.s",
    ],
)

otbn_library(
    name = "lcm",
    srcs = [
        "lcm.s",
    ],
)

otbn_library(
    name = "montmul",
    srcs = [
        "montmul.s",
    ],
)

otbn_library(
    name = "mul",
    srcs = [
        "mul.s",
    ],
)

otbn_library(
    name = "primality",
    srcs = [
        "primality.s",
    ],
)

otbn_library(
    name = "rsa_keygen",
    srcs = [
        "rsa_keygen.s",
    ],
)

otbn_binary(
    name = "run_rsa_keygen",
    srcs = [
        "run_rsa_keygen.s",
    ],
    deps = [
        ":div",
        ":gcd",
        ":lcm",
        ":montmul",
        ":mul",
        ":primality",
        ":rsa_keygen",
    ],
)

otbn_binary(
    name = "run_rsa_keygen_v2",
    srcs = [
        "run_rsa_keygen_v2.s",
    ],
)

otbn_binary(
    name = "run_rsa_keygen_v3",
    srcs = [
        "run_rsa_keygen_v3.s",
    ],
)

otbn_binary(
    name = "run_rsa_keygen_v4",
    srcs = [
        "run_rsa_keygen_v4.s",
    ],
)

otbn_library(
    name = "0fafc2f_div",
    srcs = [
        "0fafc2f_div.s",
    ],
)

otbn_library(
    name = "0fafc2f_gcd",
    srcs = [
        "0fafc2f_gcd.s",
    ],
)

otbn_library(
    name = "0fafc2f_lcm",
    srcs = [
        "0fafc2f_lcm.s",
    ],
)

otbn_library(
    name = "0fafc2f_montmul",
    srcs = [
        "0fafc2f_montmul.s",
    ],
)

otbn_library(
    name = "0fafc2f_mul",
    srcs = [
        "0fafc2f_mul.s",
    ],
)

otbn_library(
    name = "0fafc2f_primality",
    srcs = [
        "0fafc2f_primality.s",
    ],
)

otbn_library(
    name = "0fafc2f_rsa_keygen",
    srcs = [
        "0fafc2f_rsa_keygen.s",
    ],
)

otbn_binary(
    name = "0fafc2f_run_rsa_keygen",
    srcs = [
        "0fafc2f_run_rsa_keygen.s",
    ],
    deps = [
        ":0fafc2f_div",
        ":0fafc2f_gcd",
        ":0fafc2f_lcm",
        ":0fafc2f_montmul",
        ":0fafc2f_mul",
        ":0fafc2f_primality",
        ":0fafc2f_rsa_keygen",
    ],
)

otbn_library(
    name = "0fafc2f_div_cust",
    srcs = [
        "0fafc2f_div_cust.s",
    ],
)

otbn_library(
    name = "0fafc2f_gcd_cust",
    srcs = [
        "0fafc2f_gcd_cust.s",
    ],
)

otbn_library(
    name = "0fafc2f_lcm_cust",
    srcs = [
        "0fafc2f_lcm_cust.s",
    ],
)

otbn_library(
    name = "0fafc2f_montmul_cust",
    srcs = [
        "0fafc2f_montmul_cust.s",
    ],
)

otbn_library(
    name = "0fafc2f_mul_cust",
    srcs = [
        "0fafc2f_mul_cust.s",
    ],
)

otbn_library(
    name = "0fafc2f_primality_cust",
    srcs = [
        "0fafc2f_primality_cust.s",
    ],
)

otbn_library(
    name = "0fafc2f_rsa_keygen_cust",
    srcs = [
        "0fafc2f_rsa_keygen_cust.s",
    ],
)

otbn_binary(
    name = "0fafc2f_run_rsa_keygen_cust",
    srcs = [
        "0fafc2f_run_rsa_keygen_cust.s",
    ],
    deps = [
        ":0fafc2f_div_cust",
        ":0fafc2f_gcd_cust",
        ":0fafc2f_lcm_cust",
        ":0fafc2f_montmul_cust",
        ":0fafc2f_mul_cust",
        ":0fafc2f_primality_cust",
        ":0fafc2f_rsa_keygen_cust",
    ],
)

otbn_library(
    name = "ed25519",
    srcs = [
        "ed25519.s",
    ],
)

otbn_library(
    name = "ed25519_scalar",
    srcs = [
        "ed25519_scalar.s",
    ],
)

otbn_library(
    name = "field25519",
    srcs = [
        "field25519.s",
    ],
)

otbn_library(
    name = "modexp",
    srcs = [
        "modexp.s",
    ],
)

otbn_library(
    name = "p256",
    srcs = [
        "p256.s",
    ],
)

otbn_binary(
    name = "p256_ecdsa",
    srcs = [
        "p256_ecdsa.s",
    ],
    deps = [
        ":p256",
    ],
)

otbn_library(
    name = "p384_base",
    srcs = [
        "p384_base.s",
    ],
)

otbn_library(
    name = "p384_sign",
    srcs = [
        "p384_sign.s",
    ],
)

otbn_library(
    name = "p384_verify",
    srcs = [
        "p384_verify.s",
    ],
)

otbn_binary(
    name = "rsa",
    srcs = [
        "rsa.s",
    ],
    deps = [
        ":modexp",
    ],
)

otbn_library(
    name = "rsa_verify",
    srcs = [
        "rsa_verify.s",
    ],
)

otbn_library(
    name = "rsa_verify_3072",
    srcs = [
        "//sw/vendor:veri-titan/gen/otbn_modexp.s",
    ],
)

otbn_library(
    name = "rsa_verify_3072_m0inv",
    srcs = [
        "rsa_verify_3072_m0inv.s",
    ],
)

otbn_library(
    name = "rsa_verify_3072_rr",
    srcs = [
        "rsa_verify_3072_rr.s",
    ],
)

otbn_binary(
    name = "run_rsa_verify_3072",
    srcs = [
        "run_rsa_verify_3072.s",
    ],
    deps = [
        ":rsa_verify_3072",
        ":rsa_verify_3072_m0inv",
        ":rsa_verify_3072_rr",
    ],
)

otbn_binary(
    name = "run_rsa_verify_3072_rr_modexp",
    srcs = [
        "run_rsa_verify_3072_rr_modexp.s",
    ],
    deps = [
        ":rsa_verify_3072",
        ":rsa_verify_3072_rr",
    ],
)

otbn_binary(
    name = "p256_ecdsa_sca",
    srcs = [
        "p256_ecdsa_sca.s",
    ],
    deps = [
        ":p256",
    ],
)

otbn_binary(
    name = "p384_ecdsa_sca",
    srcs = [
        "p384_ecdsa_sca.s",
    ],
    deps = [
        ":p384_base",
        ":p384_sign",
    ],
)

otbn_library(
    name = "sha512",
    srcs = [
        "sha512.s",
    ],
)

otbn_library(
    name = "x25519",
    srcs = [
        "x25519.s",
    ],
)

otbn_binary(
    name = "x25519_sideload",
    srcs = [
        "x25519_sideload.s",
    ],
    deps = [
        ":field25519",
        ":x25519",
    ],
)
