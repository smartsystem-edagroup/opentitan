#ifndef HASHMAP_H
#define HASHMAP_H

#define TABLE_SIZE 128u //16u   /* meglio una potenza di 2 */
#define HM_EMPTY    0
#define HM_USED     1
#define HM_DELETED  2

#define HM_OK        0
#define HM_UPDATED   1
#define HM_TRUE      1
#define HM_FALSE     0
#define HM_ERR_FULL -1

typedef struct {
    uint32_t key;
    uint32_t value;
    uint8_t state;
    uint32_t iv[4];
    uint32_t aes_key[8];

} HashEntry;

void hashmap_init(void);
static uint32_t bucket_index(uint32_t hashValue);
int hashmap_push(uint32_t hashValue, uint32_t value);
int hashmap_push_iv(uint32_t hashValue, uint32_t * iv);
int hashmap_get(uint32_t hashValue, uint32_t *outValue, uint32_t *iv);
int hashmap_pop(uint32_t hashValue);
int hashmap_push_random(uint32_t key, uint32_t value, uint32_t *iv, uint32_t *aes_key);
int hashmap_get_random(uint32_t key, uint32_t *out_value, uint32_t *iv, uint32_t *aes_key);
uint32_t hashmap_get_count();


#endif //HASHMAP_H