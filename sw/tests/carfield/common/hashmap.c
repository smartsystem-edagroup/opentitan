#include <stdint.h>
#include <hashmap.h>

#include <stdint.h>
#include <stddef.h>

#include "sw/device/silicon_creator/rom/uart.h"
#include "sw/device/silicon_creator/rom/string_lib.h"



static HashEntry table[TABLE_SIZE];

/* =========================
   Inizializzazione
   ========================= */
void hashmap_init(void) {
    uint32_t i;
    for (i = 0; i < TABLE_SIZE; i++) {
        table[i].key = 0;
        table[i].value = 0;
        table[i].state = HM_EMPTY;
    }
}

/* =========================
   Hash -> indice
   TABLE_SIZE potenza di 2
   ========================= */
static uint32_t bucket_index(uint32_t key) {
    return key & (TABLE_SIZE - 1u);
}

/* =========================
   push: inserisce o aggiorna
   ritorna:
   HM_OK       -> inserito
   HM_UPDATED  -> aggiornato
   HM_ERR_FULL -> tabella piena
   ========================= */
int hashmap_push(uint32_t key, uint32_t value) {
    uint32_t i;
    uint32_t idx = bucket_index(key);
    int first_deleted = -1;
    for (i = 0; i < TABLE_SIZE; i++) {
        uint32_t pos = (idx + i) & (TABLE_SIZE - 1u);

        if (table[pos].state == HM_USED) {
            if (table[pos].key == key) {
                table[pos].value = value;
                return HM_UPDATED;
            }
        } else if (table[pos].state == HM_DELETED) {
            if (first_deleted == -1) {
                first_deleted = (int)pos;
            }
        } else { /* HM_EMPTY */
            if (first_deleted != -1) {
                pos = (uint32_t)first_deleted;
            }

            table[pos].key = key;
            table[pos].value = value;
            table[pos].state = HM_USED;
            return HM_OK;
        }
    }

    /* tabella piena ma magari c'era un DELETED */
    if (first_deleted != -1) {
        uint32_t pos = (uint32_t)first_deleted;
        table[pos].key = key;
        table[pos].value = value;
        table[pos].state = HM_USED;
        return HM_OK;
    }
    // printf("SONO PIENA!!!\r\n");
    asm volatile("wfi");
    return HM_ERR_FULL;
}

int hashmap_push_random(uint32_t key, uint32_t value, uint32_t *iv, uint32_t *aes_key) {
    uint32_t i;
    uint32_t idx = bucket_index(key);
    int first_deleted = -1;

        // printf("[HASHMAP] Pushing key %x\r\n",key);


    for (i = 0; i < TABLE_SIZE; i++) {
        uint32_t pos = (idx + i) & (TABLE_SIZE - 1u);

        if (table[pos].state == HM_USED) {
            if (table[pos].key == key) {
                table[pos].value = value;

                table[pos].iv[0] = iv[0];
                table[pos].iv[1] = iv[1];
                table[pos].iv[2] = iv[2];
                table[pos].iv[3] = iv[3];

                table[pos].aes_key[0] = aes_key[0];
                table[pos].aes_key[1] = aes_key[1];
                table[pos].aes_key[2] = aes_key[2];
                table[pos].aes_key[3] = aes_key[3];
                table[pos].aes_key[4] = aes_key[4];
                table[pos].aes_key[5] = aes_key[5];
                table[pos].aes_key[6] = aes_key[6];
                table[pos].aes_key[7] = aes_key[7];

                return HM_UPDATED;
            }
        } else if (table[pos].state == HM_DELETED) {
            if (first_deleted == -1) {
                first_deleted = (int)pos;
            }
        } else { /* HM_EMPTY */
            if (first_deleted != -1) {
                pos = (uint32_t)first_deleted;
            }

            table[pos].key = key;
            table[pos].value = value;

            table[pos].iv[0] = iv[0];
            table[pos].iv[1] = iv[1];
            table[pos].iv[2] = iv[2];
            table[pos].iv[3] = iv[3];

            table[pos].aes_key[0] = aes_key[0];
            table[pos].aes_key[1] = aes_key[1];
            table[pos].aes_key[2] = aes_key[2];
            table[pos].aes_key[3] = aes_key[3];
            table[pos].aes_key[4] = aes_key[4];
            table[pos].aes_key[5] = aes_key[5];
            table[pos].aes_key[6] = aes_key[6];
            table[pos].aes_key[7] = aes_key[7];
            
            table[pos].state = HM_USED;
            return HM_OK;
        }
    }

    /* tabella piena ma magari c'era un DELETED */
    if (first_deleted != -1) {
        uint32_t pos = (uint32_t)first_deleted;
        table[pos].key = key;
        table[pos].value = value;

        table[pos].iv[0] = iv[0];
        table[pos].iv[1] = iv[1];
        table[pos].iv[2] = iv[2];
        table[pos].iv[3] = iv[3];

        table[pos].aes_key[0] = aes_key[0];
        table[pos].aes_key[1] = aes_key[1];
        table[pos].aes_key[2] = aes_key[2];
        table[pos].aes_key[3] = aes_key[3];
        table[pos].aes_key[4] = aes_key[4];
        table[pos].aes_key[5] = aes_key[5];
        table[pos].aes_key[6] = aes_key[6];
        table[pos].aes_key[7] = aes_key[7];

        table[pos].state = HM_USED;
        return HM_OK;
    }

    return HM_ERR_FULL;
}




/* =========================
   push_iv: inserisce o aggiorna IV
   ritorna:
   HM_OK       -> inserito
   HM_UPDATED  -> aggiornato
   HM_ERR_FULL -> tabella piena
   ========================= */
int hashmap_push_iv(uint32_t key, uint32_t* iv) {
    uint32_t i;
    uint32_t idx = bucket_index(key);
    int first_deleted = -1;

    for (i = 0; i < TABLE_SIZE; i++) {
        uint32_t pos = (idx + i) & (TABLE_SIZE - 1u);

        if (table[pos].state == HM_USED) {
            if (table[pos].key == key) {
                //Push dell'IV solo se ho già transfer_id in hashmap
                table[pos].iv[0] = iv[0];
                table[pos].iv[1] = iv[1];
                table[pos].iv[2] = iv[2];
                table[pos].iv[3] = iv[3];
                
                return HM_UPDATED;
            }
        } else{
            return HM_ERR_FULL;
        }
    }
}






/* =========================
   get: cerca una chiave
   ritorna HM_TRUE se trovata
   ========================= */
int hashmap_get(uint32_t key, uint32_t *out_value, uint32_t *iv) {
    // printf("%x\r\n",key);
    uint32_t i;
    uint32_t idx = bucket_index(key);

    for (i = 0; i < TABLE_SIZE; i++) {
        uint32_t pos = (idx + i) & (TABLE_SIZE - 1u);

        if (table[pos].state == HM_EMPTY) {
            return HM_FALSE;
        }

        if (table[pos].state == HM_USED && table[pos].key == key) {
            if (out_value != NULL) {
                *out_value = table[pos].value;
                iv[0] = table[pos].iv[0];
                iv[1] = table[pos].iv[1];
                iv[2] = table[pos].iv[2];
                iv[3] = table[pos].iv[3];
                
            }
            return HM_TRUE;
        }
    }

    return HM_FALSE;
}

int hashmap_get_random(uint32_t key, uint32_t *out_value, uint32_t *iv, uint32_t *aes_key) {
    // printf("%x\r\n",key);
    uint32_t i;
    uint32_t idx = bucket_index(key);

    for (i = 0; i < TABLE_SIZE; i++) {
        uint32_t pos = (idx + i) & (TABLE_SIZE - 1u);

        if (table[pos].state == HM_EMPTY) {
            return HM_FALSE;
        }

        if (table[pos].state == HM_USED && table[pos].key == key) {
            if (out_value != NULL) {
                *out_value = table[pos].value;
                iv[0] = table[pos].iv[0];
                iv[1] = table[pos].iv[1];
                iv[2] = table[pos].iv[2];
                iv[3] = table[pos].iv[3];
                aes_key[0] = table[pos].aes_key[0];
                aes_key[1] = table[pos].aes_key[1];
                aes_key[2] = table[pos].aes_key[2];
                aes_key[3] = table[pos].aes_key[3];
                aes_key[4] = table[pos].aes_key[4];
                aes_key[5] = table[pos].aes_key[5];
                aes_key[6] = table[pos].aes_key[6];
                aes_key[7] = table[pos].aes_key[7];
                
            }
            return HM_TRUE;
        }
    }

    return HM_FALSE;
}

/* =========================
   pop: rimuove una chiave
   ritorna HM_TRUE se rimossa
   ========================= */
int hashmap_pop(uint32_t key) {
    uint32_t i;
    uint32_t idx = bucket_index(key);

    for (i = 0; i < TABLE_SIZE; i++) {
        uint32_t pos = (idx + i) & (TABLE_SIZE - 1u);

        if (table[pos].state == HM_EMPTY) {
            return HM_FALSE;
        }

        if (table[pos].state == HM_USED && table[pos].key == key) {
            table[pos].state = HM_DELETED;
            return HM_TRUE;
        }
    }

    return HM_FALSE;
}

uint32_t hashmap_get_count(void) {
    uint32_t count = 0;
    for (uint32_t i = 0; i < TABLE_SIZE; i++) {
        if (table[i].state == HM_USED) {
            count++;
        }
    }
    return count;
}