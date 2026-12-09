#include "utils.h"

static inline void irq_disable(void) {
  asm volatile ("csrc mstatus, %0" :: "r"(0x8)); // clear MIE bit (bit 3)
}

static inline void irq_enable(void) {
  asm volatile ("csrs mstatus, %0" :: "r"(0x8)); // set MIE bit
}

static inline void plic_drain(void) {
  while (1) {
    uint32_t iid = *PLIC_CLAIM_COMPLETE;
    if (iid == 0) break;
    *PLIC_CLAIM_COMPLETE = iid;
  }
}

static void plic_enable_all(void) {
  // 1) Priorità: ID 0 è riservato, parto da 1
  for (uint32_t id = 1; id < PLIC_MAX_SOURCES; ++id) {
    volatile uint32_t *prio = (volatile uint32_t *)(PLIC_PRIO_BASE + 4u * id);
    *prio = 1;
  }

  // 2) Enable bitmap: 32 sorgenti per word
  for (uint32_t w = 0; w < (PLIC_MAX_SOURCES + 31u) / 32u; ++w) {
    volatile uint32_t *en = (volatile uint32_t *)(PLIC_ENABLE_BASE + 4u * w);
    *en = 0xFFFFFFFFu;
  }
}

void debug_print_transfer(uint32_t letter0, uint32_t letter1) {

    
    
    // Analisi di letter0 (Pointer alla struct)
    memory_transfer_operation_altered_t *task = (memory_transfer_operation_altered_t *) letter0;
        if (task == NULL) {
          printf("OT_FLAGS = %d\r\n",letter1);
        return;
    }

    printf("\r\n--- [MBOX MESSAGE %x DEBUG INFO] ---\r\n",task->transfer_id);
    
    // Analisi di letter1 (Flags)
    printf("Raw Letter1 (Flags): 0x%08x\r\n", letter1);
    printf("  - Geometria:     %s\r\n", (letter1 & GEOMETRY_MASK)  ? "2D (Strided)" : "1D (Lineare)");
    printf("  - Tipo Dati:     %s\r\n", (letter1 & WEIGHT_MASK)      ? "PESI (Weights)" : "ATTIVAZIONI (Activations)");
    printf("  - Operazione:    %s\r\n", (letter1 & OPERATION_MASK) ? "DECIFRATURA" : "CIFRATURA");
    printf("  - Operazione:    %s\r\n", (letter1 & SECURE_MASK) ? "SECURE" : "UNSECURE");
    printf("Raw Letter0 (Addr):  0x%08x\r\n", letter0);
    

    // Stampa i campi della struct
    printf("Contenuto Struct:\r\n");
    printf("  - Src Addr:      0x%08x\r\n", (uint32_t)task->src);
    printf("  - Dst Addr:      0x%08x\r\n", (uint32_t)task->dst);
    printf("  - Tot Size:      0x%x (%d bytes)\r\n", task->size, task->size);
    
    // Se è un trasferimento 2D, stampa i parametri extra
    if (letter1 & GEOMETRY_MASK) {
        printf("  - 2D Details:\r\n");
        printf("    - Line Size:   0x%x (%d)\r\n", task->size_1d, task->size_1d);
        printf("    - Reps:        %d\r\n", task->repetitions);
        printf("    - Src Stride:  %d\r\n", task->src_stride);
        printf("    - Dst Stride:  %d\r\n", task->dst_stride);
    }
    printf("-------------------------\r\n");
}

void dump_memory_transfer(memory_transfer_operation_altered_t *op, uint32_t flags) {
    printf("\r\n==================================================\n");
    printf("  MEMORY TRANSFER DUMP (ID: %x)\n", op->transfer_id);
    printf("==================================================\n");

    // 1. Decodifica dei Flags (Logica dei bitmask)
    printf(" FLAGS      : [0x%08x]\n", flags);
    printf(" TYPE       : %s\n", (flags & INIT_MASK)    ? "INITIALIZATION" : 
                                (flags & CLEAR_MASK)   ? "MEMORY CLEAR" :
                                (flags & HMAC_MASK)    ? "HMAC SIGN CHECK" : "DATA TRANSFER");
    
    printf(" SECURITY   : [%s] %s\n", 
           (flags & SECURE_MASK) ? "SECURE" : "PLAIN",
           (flags & SECURE_MASK) ? ((flags & OPERATION_MASK) ? "(DECRYPT)" : "(ENCRYPT)") : "");

    printf(" DATA CLASS : %s\n", (flags & WEIGHT_MASK)   ? "WEIGHTS/CONSTANTS" : "ACTIVATIONS");
    printf(" GEOMETRY   : %s\n", (flags & GEOMETRY_MASK) ? "2D (Stride enabled)" : "1D (Linear)");

    printf("--------------------------------------------------\n");

    // 2. Indirizzi e Chiavi
    printf(" SRC ADDR   : %x (Key: 0x%08x)\n", op->src, op->src_key);
    printf(" DST ADDR   : %x (Key: 0x%08x)\n", op->dst, op->dst_key);

    // 3. Dimensioni e Geometria
    if (flags & GEOMETRY_MASK) {
        printf(" SIZE TOTAL : %u bytes\n", op->size);
        printf(" 2D CONFIG  : %u reps x %u bytes (1D Size)\n", op->repetitions, op->size_1d);
        printf(" STRIDES    : SRC: %u | DST: %u\n", op->src_stride, op->dst_stride);
    } else {
        printf(" SIZE       : %u bytes\n", op->size);
    }

    printf("==================================================\r\n");
}

void utils_entropy_init(void) {

  int volatile * edn_enable, * csrng_enable, * entropy_src_enable;

  entropy_src_enable = (int *) 0xc1160024;
  *entropy_src_enable = 0x00909099;

  entropy_src_enable = (int *) 0xc1160020;
  *entropy_src_enable = 0x00000006;

  csrng_enable = (int *) 0xc1150014;
  *csrng_enable = 0x00000666;

  edn_enable = (int *) 0xc1170014;
  *edn_enable = 0x00009966;

}

void mem_init(uint32_t base, uint32_t size, bool mod) {
    int* ptr = (int*) base;
    size_t num_words = size / sizeof(int);
    for (size_t i = 0; i < num_words; ++i) {
        ptr[i] = mod ? i : 0;
    }
}

bool compare_mem(uint32_t b1, uint32_t b2, uint32_t size) {
  uint32_t* ptr1 = (uint32_t*) b1;
  uint32_t* ptr2 = (uint32_t*) b2;
  int err=0;
  for (uint32_t i = 0; i < size/4; ++i) {
    if(ptr1[i] != ptr2[i]){
      err++;
    }
  }
  return err;
}

void printf_mem(uint32_t b1, uint32_t size) {
  uint32_t* ptr1 = (uint32_t*) b1;
  for (uint32_t i = 0; i < size/4; ++i) {
    printf("%d - 0x%x: %x\r\n", i, &(ptr1[i]), ptr1[i]);
   }
}

bool addr_test(uint32_t b1, uint32_t size) {
  int next_id;
  printf(" --- init memory ---\r\n");
  mem_init(b1, size, 1);
  printf(" --- print memory content ---\r\n");
  printf_mem(b1, size);
  return 0;
}

uint32_t from_int8(const int8_t *p)
{
    return ((uint32_t)(uint8_t)p[0])       |
           ((uint32_t)(uint8_t)p[1] << 8)  |
           ((uint32_t)(uint8_t)p[2] << 16) |
           ((uint32_t)(uint8_t)p[3] << 24);
}

void add_units_128(uint32_t W[4], uint32_t q)
{
    uint64_t s;
    uint32_t carry;

    s = (uint64_t)W[3] + ((uint64_t)q << 24);
    W[3] = (uint32_t)s;
    carry = (uint32_t)(s >> 32);

    if (!carry) return;

    s = (uint64_t)W[2] + carry;
    W[2] = (uint32_t)s;
    carry = (uint32_t)(s >> 32);

    if (!carry) return;

    s = (uint64_t)W[1] + carry;
    W[1] = (uint32_t)s;
    carry = (uint32_t)(s >> 32);

    if (!carry) return;

    s = (uint64_t)W[0] + carry;
    W[0] = (uint32_t)s;
}

static uint32_t bswap32(uint32_t x)
{
    return ((x & 0x000000FFu) << 24) |
           ((x & 0x0000FF00u) <<  8) |
           ((x & 0x00FF0000u) >>  8) |
           ((x & 0xFF000000u) >> 24);
}

/*
 * Somma 'add' a un numero da 128 bit rappresentato in 4 word da 32 bit.
 *
 * Formato atteso:
 * - W[0] = word più significativa
 * - W[3] = word meno significativa
 * - ogni word è memorizzata/stampata nel tuo formato "little-endian visuale"
 *
 * La funzione è deterministica: stesso input -> stesso output.
 */
void add_u128_leword_visual(uint32_t W[4], uint32_t add)
{
    uint32_t X[4];
    uint64_t sum;
    uint32_t carry;

    /* 1) converto ogni word dal tuo formato al formato canonico */
    X[0] = bswap32(W[0]);
    X[1] = bswap32(W[1]);
    X[2] = bswap32(W[2]);
    X[3] = bswap32(W[3]);

    /* 2) somma standard sulla word meno significativa */
    sum = (uint64_t)X[3] + add;
    X[3] = (uint32_t)sum;
    carry = (uint32_t)(sum >> 32);

    if (carry) {
        sum = (uint64_t)X[2] + carry;
        X[2] = (uint32_t)sum;
        carry = (uint32_t)(sum >> 32);

        if (carry) {
            sum = (uint64_t)X[1] + carry;
            X[1] = (uint32_t)sum;
            carry = (uint32_t)(sum >> 32);

            if (carry) {
                sum = (uint64_t)X[0] + carry;
                X[0] = (uint32_t)sum;
            }
        }
    }

    /* 3) riconverto nel tuo formato */
    W[0] = bswap32(X[0]);
    W[1] = bswap32(X[1]);
    W[2] = bswap32(X[2]);
    W[3] = bswap32(X[3]);
}

uint32_t swap_endianness(uint32_t x) {
    return ((x & 0x000000FFU) << 24) |
           ((x & 0x0000FF00U) << 8)  |
           ((x & 0x00FF0000U) >> 8)  |
           ((x & 0xFF000000U) >> 24);
}
