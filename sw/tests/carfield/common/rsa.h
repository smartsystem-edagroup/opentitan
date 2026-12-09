#include "hw/top_earlgrey/sw/autogen/top_earlgrey.h"

#include "sw/device/lib/testing/test_framework/ottf_main.h"
#include "sw/device/lib/testing/test_framework/check.h"
#include "sw/device/lib/dif/dif_uart.h"

#include "sw/device/lib/dif/dif_otbn.h"
#include "sw/device/lib/runtime/otbn.h"
#include "sw/device/lib/dif/dif_hmac.h"
#include "sw/device/lib/testing/hmac_testutils.h"

#include "sw/device/silicon_creator/rom/uart.h"
#include "sw/device/silicon_creator/rom/string_lib.h"
#include "sw/device/lib/runtime/ibex.h"
#include "sw/device/lib/base/abs_mmio.h"

#include "sw/device/lib/arch/device.h"
#include "sw/device/lib/base/mmio.h"
#include "sw/device/lib/base/bitfield.h"
#include "sw/device/lib/base/memory.h"
#include "otbn_regs.h"

OTBN_DECLARE_APP_SYMBOLS(rsa);
OTBN_DECLARE_SYMBOL_ADDR(rsa, mode);
OTBN_DECLARE_SYMBOL_ADDR(rsa, n_limbs);
OTBN_DECLARE_SYMBOL_ADDR(rsa, inout);
OTBN_DECLARE_SYMBOL_ADDR(rsa, modulus);
OTBN_DECLARE_SYMBOL_ADDR(rsa, exp);

typedef enum {RSA_ENCRYPT = 1, RSA_DECRYPT = 2 } RSA_MODE;

static const otbn_app_t kOtbnAppRsa = OTBN_APP_T_INIT(rsa);
static const otbn_addr_t kOtbnVarRsaMode = OTBN_ADDR_T_INIT(rsa, mode);
static const otbn_addr_t kOtbnVarRsaNLimbs = OTBN_ADDR_T_INIT(rsa, n_limbs);
static const otbn_addr_t kOtbnVarRsaInOut = OTBN_ADDR_T_INIT(rsa, inout);
static const otbn_addr_t kOtbnVarRsaModulus = OTBN_ADDR_T_INIT(rsa, modulus);
static const otbn_addr_t kOtbnVarRsaExp = OTBN_ADDR_T_INIT(rsa, exp);

#define TITANSSL_SIZE_KEY 128
#define TITANSSL_CFG_DEBUG

#define TITANSSL_ADDR_PLAIN   0xe0002000
#define TITANSSL_ADDR_CIPHER  0xe0003000
#define TITANSSL_ADDR_MODULUS 0xe0004000
#define TITANSSL_ADDR_PRIVATE 0xe0005000


void titanssl_rsa_modexp(   const uint32_t * in, 
                            uint32_t * out, 
                            const uint32_t * modulus, 
                            const uint32_t * exp, 
                            uint32_t mode, 
                            uint32_t rsa_words
                        );

// Decifratura RSAES-OAEP con SHA-256 e MGF1-SHA-256, label vuota.
// Compatibile con Python:
//   pub.encrypt(pt, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
//                                algorithm=hashes.SHA256(), label=None))
//
// Il blocco in ingresso è un array di uint32_t, parola 0 = la meno significativa (formato OTBN).

#define RSA_OAEP_MAX_WORDS 128          // fino a RSA-4096

#define RSA_OAEP_ERR_PARAMS  (-1)       // rsa_words non valido o msg troppo piccolo
#define RSA_OAEP_ERR_DECRYPT (-2)       // padding non valido (chiave o ciphertext errati)
#define RSA_OAEP_ERR_HASH    (-3)       // l'HMAC di OT non dà SHA-256("abc") atteso

// Unpadding OAEP del risultato di c^d mod n.
//   em        : uscita della tua decrypt (rsa_words parole, parola 0 = meno significativa)
//   rsa_words : 32 per RSA-1024, 64 per RSA-2048
//   msg       : buffer di uscita, msg_max byte
// Ritorna la lunghezza del messaggio (>= 0) oppure un RSA_OAEP_ERR_*.
int rsa_oaep_sha256_decode(const uint32_t *em, uint32_t rsa_words,
                           uint8_t *msg, uint32_t msg_max);


void rsa_oaep_hw_sha256(const uint8_t *data, uint32_t len, dif_hmac_digest_t *digest);
