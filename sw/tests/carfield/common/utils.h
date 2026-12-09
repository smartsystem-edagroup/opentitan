#include <stdint.h>
#include <stddef.h>
#include "sw/device/silicon_creator/rom/uart.h"
#include "sw/device/silicon_creator/rom/string_lib.h"

#ifndef UTILS_H
#define UTILS_H


#define PLIC_PRIO_BASE    0xC8000000u
#define PLIC_ENABLE_BASE  0xC8002000u
#define PLIC_CLAIM_COMPLETE ((volatile uint32_t *)0xC8200004)
#define PLIC_MAX_SOURCES  160

#define L2_BASE          0x78000000
#define L3_BASE          0x80000000

#define INT_CLUSTER_BOOTEN_ADDR 0x210020DC
#define INT_CLUSTER_FETCHEN_ADDR 0x210020C0


#define TCDM_BASE      0xfff00000
//#define TCDM_BASE      0xf0000000


#define GEOMETRY_MASK (1 << 0) // 0 = trasferimento 1d, 2 = trasferimento 2d
#define WEIGHT_MASK (1 << 1) // 0 = attivazioni intermedie, 1 = pesi
#define OPERATION_MASK (1 << 2)  // 0 = encrypt, 1 = decrypt
#define SECURE_MASK (1 << 3) // 0 = ignora i bit precedenti e fai trasferimento non sicuro, 1 = prendi in conto i bit precedenti 
#define INIT_MASK (1 << 4) // 1 = messaggio di init prima di esecuzione della network
#define CLEAR_MASK (1 << 5) // 1 = clear della hashmap interna ad opentitan
#define HMAC_MASK (1 << 6) // 1 = effettua controllo hmac sul payload passato
#define END_MASK (1 << 7) // 1 = segnala ad opentitan che l'esecuzione è completa 
#define IV_MASK (1 << 8) // 1 = store dell'IV relativo ai pesi
#define FENCE_MASK (1 << 9) // 1 = Il cluster si è messo in attesa dei trasferimenti
#define CODE_SIG_MASK (1 << 10) // 1 = Il messaggio contiene esponente pubblico e modulo, e l'indirizzo da cui verificare la firma
#define HOST_MASK 0xFF000000 // segnala ad opentitan che il messaggio arriva dall'host domain. 

typedef struct memory_transfer_operation {
  void *src;      
  void *dst;      
  uint32_t size;  
  uint32_t src_stride;
  uint32_t dst_stride;
  uint32_t repetitions;  
  uint32_t size_1d;
  uint32_t transfer_id;
} memory_transfer_operation_t;

typedef struct memory_transfer_operation_altered {
  void *src;      
  void *dst;      
  uint32_t size;  
  uint32_t src_stride;
  uint32_t dst_stride;
  uint32_t repetitions;  
  uint32_t size_1d;
  uint32_t transfer_id;
  uint32_t src_key;
  uint32_t dst_key;
} memory_transfer_operation_altered_t;

typedef struct{
  uint32_t n_addr;      // modulo: uint32_t[rsa_words]
  uint32_t e_addr;      // esponente pubblico: uint32_t
  uint32_t sig_addr;    // firma: uint32_t[rsa_words]
  uint32_t code_addr;   // .text
  uint32_t code_size;   // byte di .text
  uint32_t rsa_words;   // parole a 32 bit di modulo e firma
} code_sig_req_t;

typedef struct buffering_2d {
  volatile uint32_t transfer_id;
  volatile uint32_t size_total;
  volatile uint32_t size_partial;
  volatile uint32_t start;
  volatile uint32_t dst;
} buffering_2d_t;

typedef struct secure_transfer{
  uint32_t address;
  uint32_t iv[4];
  uint32_t key[8];
  bool isEmpty;
} secure_transfer_t;

static inline void irq_disable(void);
static inline void irq_enable(void);
static inline void plic_drain(void);
static void plic_enable_all(void);

void debug_print_transfer(uint32_t letter0, uint32_t letter1);
void utils_entropy_init(void);
void mem_init(uint32_t base, uint32_t size, bool mod);
bool compare_mem(uint32_t b1, uint32_t b2, uint32_t size);
void printf_mem(uint32_t b1, uint32_t size);
bool addr_test(uint32_t b1, uint32_t size);
uint32_t from_int8(const int8_t *p); 
void add_units_128(uint32_t W[4], uint32_t q);
void add_u128_leword_visual(uint32_t W[4], uint32_t add);
uint32_t swap_endianness(uint32_t x);
void dump_memory_transfer(memory_transfer_operation_altered_t *op, uint32_t flags);

#endif //UTILS_H