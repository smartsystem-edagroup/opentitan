// Copyright lowRISC contributors.
// Licensed under the Apache License, Version 2.0, see LICENSE for details.
// SPDX-License-Identifier: Apache-2.0

#include "sw/device/lib/runtime/ibex.h"
#include "hw/top_earlgrey/sw/autogen/top_earlgrey.h"
#include "sw/device/lib/base/memory.h"
#include "sw/device/lib/base/mmio.h"
#include "sw/device/silicon_creator/rom/uart.h"
#include "sw/device/silicon_creator/rom/string_lib.h"
#include "sw/device/lib/testing/test_framework/ottf_macros.h"
#include "sw/device/lib/testing/test_framework/ottf_main.h"

#include "titancfi_hash_table.h"

#include <stdlib.h>

// ---------- Profiling globals ----------
#if TITANCFI_PROFILING
static uint32_t c_start = 0;
static uint32_t c_end   = 0;
static uint32_t c_tot   = 0;
#endif

// ---------- Hash functions ----------
static inline uint32_t murmur_32_scramble(uint32_t k) {
    k *= 0xcc9e2d51;
    k = (k << 15) | (k >> 17);
    k *= 0x1b873593;
    return k;
}

static uint32_t hash_func(const hash_key_t *key) {
    return murmur3_32((const uint8_t *)key, sizeof(hash_key_t), TITANCFI_SEED);
}

uint32_t murmur3_32(const uint8_t* key, size_t len, uint32_t seed) {
    uint32_t h = seed;
    uint32_t k;
    size_t i = 0;

    // Process 4-byte chunks
    for (; i + 4 <= len; i += 4) {
        k = *(const uint32_t *)(key + i); // evita memcpy, assumendo allineamento
        h ^= murmur_32_scramble(k);
        h = (h << 13) | (h >> 19);
        h = h * 5 + 0xe6546b64;
    }

    // Process remaining bytes
    k = 0;
    for (size_t j = len; j > i; j--) {
        k <<= 8;
        k |= key[j - 1];
    }
    h ^= murmur_32_scramble(k);

    // Finalize
    h ^= len;
    h ^= h >> 16;
    h *= 0x85ebca6b;
    h ^= h >> 13;
    h *= 0xc2b2ae35;
    h ^= h >> 16;
    return h;
}

// ---------- Hash table operations ----------
void hash_init(hash_table_t *ht) {
#if TITANCFI_MEM
    printf("[HASH INIT] @ %X \r\n", TITANCFI_L1_BASE + TITANCFI_L1_OFFSET);
    ht->table = (hash_entry_t *)(TITANCFI_L1_BASE + TITANCFI_L1_OFFSET);
#else
    ht->table = (hash_entry_t *)(TITANCFI_TCDM_BASE);
#endif
    for (size_t i = 0; i < TITANCFI_TABLE_SIZE; i++)
        ht->table[i].used = 0;
}

// void hash_insert(hash_table_t *ht, const hash_key_t *key, uint32_t value) {
//     uint32_t h = hash_func(key);
//     size_t idx = h & (TITANCFI_TABLE_SIZE - 1);

//     while (ht->table[idx].used) {
//         idx = (idx + 1) & (TITANCFI_TABLE_SIZE - 1);
//     }

//     ht->table[idx].hash  = h;
//     ht->table[idx].key   = *key; 
//     ht->table[idx].value = value;
//     ht->table[idx].used  = 1;
// }

void hash_insert(hash_table_t *ht, const hash_key_t *key, hash_value_t value) {
    uint32_t h = hash_func(key);
    size_t idx = h & (TITANCFI_TABLE_SIZE - 1);

    while (ht->table[idx].used) {
        idx = (idx + 1) & (TITANCFI_TABLE_SIZE - 1);
    }

    ht->table[idx].hash  = h;
    ht->table[idx].key   = *key; 
    ht->table[idx].value.iv[0] = value.iv[0];
    ht->table[idx].value.iv[1] = value.iv[1];
    ht->table[idx].value.iv[2] = value.iv[2];
    ht->table[idx].value.iv[3] = value.iv[3];

    ht->table[idx].value.key[0] = value.key[0];
    ht->table[idx].value.key[1] = value.key[1];
    ht->table[idx].value.key[2] = value.key[2];
    ht->table[idx].value.key[3] = value.key[3];
    ht->table[idx].value.key[4] = value.key[4];
    ht->table[idx].value.key[5] = value.key[5];
    ht->table[idx].value.key[6] = value.key[6];
    ht->table[idx].value.key[7] = value.key[7];
       
    ht->table[idx].used  = 1;
}

int hash_lookup(hash_table_t *ht, const hash_key_t *key, hash_value_t *value) {
    uint32_t h = hash_func(key);

#if TITANCFI_PROFILING
    cycles_intermediate("hashing");
#endif

    size_t idx = h & (TITANCFI_TABLE_SIZE - 1);
    while (ht->table[idx].used) { 
        if (ht->table[idx].hash == h &&
            memcmp(&ht->table[idx].key, key, sizeof(hash_key_t)) == 0) {

            *value = ht->table[idx].value;
            return 1;
        }
        idx = (idx + 1) & (TITANCFI_TABLE_SIZE - 1);
    }

    DEBUG_PRINT("NO match for key %p\r\n", key);
    return 0;
}

// void populate_table(hash_table_t *ht) {
//     for (int i = 0; i < TITANCFI_KEY_NUM; i++)
//         hash_insert(ht, &titancfi_keys[i], i);
// }

void hash_free(hash_table_t *ht) {
    (void)ht;
}

// ---------- Profiling ----------
void cycles_start(void) {
#if TITANCFI_PROFILING
    c_start = (uint32_t)ibex_mcycle_read();
#endif
}

void cycles_intermediate(const char *label) {
#if TITANCFI_PROFILING
    c_end = (uint32_t)ibex_mcycle_read();
    printf("[%s]\t cycles:\t %d \r\n", label, c_end - c_start);
    c_tot += c_end - c_start;
    c_start = (uint32_t)ibex_mcycle_read();
#endif
}

void cycles_end(void) {
#if TITANCFI_PROFILING
    printf("[TOTAL]\t tot cycles:\t %d\r\n", c_tot);
    printf("[TOTAL]\t avg cycles x key:\t %u\r\n", c_tot / TITANCFI_KEY_NUM);
#endif
}

// ---------- Main test ----------
// int main(int argc, char **argv) {
//     // Dummy memory access
//     int *tmp;
//     tmp = (int *)0x1a104074; *tmp = 1;
//     tmp = (int *)0x1a10407C; *tmp = 1;

//     int baud_rate = 9600;
//     int test_freq = 25000000;
//     uart_set_cfg(0, (test_freq / baud_rate) >> 4);

//     printf("[TITANCFI]\t hash table test\r\n");

//     hash_table_t ht;
//     uint32_t val;

// #if TITANCFI_PROFILING
//     c_tot = 0;
// #endif

//     hash_init(&ht);
//     populate_table(&ht);

//     hash_key_t key;
//     for (int i = 0; i < TITANCFI_KEY_NUM; i++) {

// #if TITANCFI_PROFILING
//         if (i == 0) cycles_start();
// #endif

//         key = titancfi_keys[i];

// #if TITANCFI_PROFILING
//         cycles_intermediate("mem access");
// #endif

//         hash_lookup(&ht, &key, &val);

// #if TITANCFI_PROFILING
//         cycles_intermediate("lookup");
// #endif
//     }

// #if TITANCFI_PROFILING
//     cycles_end();
// #endif

//     hash_free(&ht);

//     return 0;
// }
