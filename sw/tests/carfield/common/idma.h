#include <stdint.h>

#ifndef IDMA_H
#define IDMA_H

#define IDMA_BASE      0xfef00000

/* iDMA 32-3D Register Map */

// Registro di Configurazione Generale
#define IDMA_CONF                0x000  // Configurazione DMA (Protocolli, Burst, ND)

// Registri di Stato (0-15) - Offset 0x4 a 0x40
#define IDMA_STATUS_BASE         0x004
#define IDMA_STATUS(n)           (IDMA_STATUS_BASE + ((n) * 0x4)) // n: 0-15

// Lancio Trasferimento / Next ID (0-15) - Offset 0x44 a 0x80
#define IDMA_NEXT_ID_BASE        0x044
#define IDMA_NEXT_ID(n)          (IDMA_NEXT_ID_BASE + ((n) * 0x4)) // n: 0-15

// ID Transazioni Completate (0-15) - Offset 0x84 a 0xC0
#define IDMA_DONE_ID_BASE        0x084
#define IDMA_DONE_ID(n)          (IDMA_DONE_ID_BASE + ((n) * 0x4)) // n: 0-15

// Parametri Indirizzamento e Lunghezza (1D)
#define IDMA_DST_ADDR_LOW        0x0D0  // Indirizzo Destinazione (Base)
#define IDMA_SRC_ADDR_LOW        0x0D8  // Indirizzo Sorgente (Base)
#define IDMA_LENGTH_LOW          0x0E0  // Lunghezza trasferimento 1D (Byte)

// Parametri Dimensione 2 (2D)
#define IDMA_DST_STRIDE_2_LOW    0x0E8  // Stride Destinazione Dimensione 2
#define IDMA_SRC_STRIDE_2_LOW    0x0F0  // Stride Sorgente Dimensione 2
#define IDMA_REPS_2_LOW          0x0F8  // Ripetizioni Dimensione 2

// Parametri Dimensione 3 (3D)
#define IDMA_DST_STRIDE_3_LOW    0x100  // Stride Destinazione Dimensione 3
#define IDMA_SRC_STRIDE_3_LOW    0x108  // Stride Sorgente Dimensione 3
#define IDMA_REPS_3_LOW          0x110  // Ripetizioni Dimensione 3

/* Maschere Bit Utili per IDMA_CONF */
#define IDMA_CONF_ENABLE_ND_MASK (0x1 << 10)
#define IDMA_CONF_DECOUPLE_RW    (1 << 1)
#define IDMA_CONF_DECOUPLE_AW    (1 << 0)

void wait_for_idma_eot(int next_id);
int dma_wait_timeout(uint32_t id,uint32_t timeout);
uint32_t idma_issue_1d(uint32_t src, uint32_t dst, uint32_t len);
void issue_idma_2d_emulated_ext_strided(uint32_t src, uint32_t dst, uint32_t len, uint32_t d_stride, uint32_t reps); 
void issue_idma_2d_emulated_strided(uint32_t src, uint32_t dst, uint32_t len,uint32_t s_stride, uint32_t d_stride, uint32_t reps);



#endif //IDMA_H