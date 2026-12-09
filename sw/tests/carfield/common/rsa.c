#include "rsa.h"

static const dif_hmac_transaction_t kHmacTransactionConfig = {
    .digest_endianness = kDifHmacEndiannessLittle,
    .message_endianness = kDifHmacEndiannessLittle,
};

static void test_setup(mmio_region_t base_addr, dif_hmac_t *hmac) {
  CHECK_DIF_OK(dif_hmac_init(base_addr, hmac));
}

// If `key` == NULL use SHA256 mode, otherwise use the provided key in HMAC mode.
static void test_start(const dif_hmac_t *hmac, const uint8_t *key) {
  if (key == NULL) {
    CHECK_DIF_OK(dif_hmac_mode_sha256_start(hmac, kHmacTransactionConfig));
  } else {
    CHECK_DIF_OK(dif_hmac_mode_hmac_start(hmac, key, kHmacTransactionConfig));
  }
}

static void run_hmac(const dif_hmac_t *hmac) {
  CHECK_DIF_OK(dif_hmac_process(hmac));
}

void titanssl_rsa_modexp(   const uint32_t * in, 
                            uint32_t * out, 
                            const uint32_t * modulus, 
                            const uint32_t * exp, 
                            uint32_t mode, 
                            uint32_t rsa_words
                        )
    {
    otbn_t otbn_ctx;
    uint32_t n_limbs; // Un limb OTBN contiene 256 bit, quindi 8 word

    // Get OTBN base address
    otbn_ctx.app_is_loaded = false;
    otbn_ctx.dif.base_addr = mmio_region_from_addr(TOP_EARLGREY_OTBN_BASE_ADDR);

    // Load OTBN application
    otbn_load_app(&otbn_ctx, kOtbnAppRsa);

    // Write input arguments to OTBN
    n_limbs = rsa_words / 8;
    uint32_t key_size = rsa_words * 4;
    otbn_copy_data_to_otbn(&otbn_ctx, sizeof(uint32_t), &mode, kOtbnVarRsaMode);
    otbn_copy_data_to_otbn(&otbn_ctx, sizeof(uint32_t), &n_limbs, kOtbnVarRsaNLimbs);
    otbn_copy_data_to_otbn(&otbn_ctx, key_size, modulus, kOtbnVarRsaModulus);
    otbn_copy_data_to_otbn(&otbn_ctx, key_size, exp, kOtbnVarRsaExp);
    otbn_copy_data_to_otbn(&otbn_ctx, key_size, in, kOtbnVarRsaInOut);

    // Call OTBN to perform operation
    otbn_execute(&otbn_ctx);
    otbn_busy_wait_for_done(&otbn_ctx);

    // Read back results.
    otbn_copy_data_from_otbn(&otbn_ctx, key_size, kOtbnVarRsaInOut, out);
}

#define HL 32               // byte di SHA-256

// SHA-256("") : hash della label vuota
static const uint8_t kLHashEmpty[HL] = {
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55};

// SHA-256("abc") : usato per capire in che ordine l'HMAC restituisce il digest
static const uint8_t kHashAbc[HL] = {
    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
    0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};

// bit 0: parole in ordine inverso, bit 1: byte invertiti in ogni parola, -1 = non ancora rilevato
static int32_t digest_order = -1;

void rsa_oaep_hw_sha256(const uint8_t *data, uint32_t len, dif_hmac_digest_t *digest) {
    dif_hmac_t hmac;
    test_setup(mmio_region_from_addr(TOP_EARLGREY_HMAC_BASE_ADDR), &hmac);
    test_start(&hmac, NULL);
    hmac_testutils_push_message(&hmac, (const char *) data, len);
    hmac_testutils_fifo_empty_polled(&hmac);
    hmac_testutils_check_message_length(&hmac, (uint64_t) len * 8);
    run_hmac(&hmac);
    hmac_testutils_finish_polled(&hmac, digest);
}

static void digest_to_bytes(const dif_hmac_digest_t *dg, uint8_t out[HL], uint32_t order) {
    for (uint32_t i = 0; i < 8; i++) {
        uint32_t w = dg->digest[(order & 1) ? 7 - i : i];
        if (order & 2)
            w = (w >> 24) | ((w >> 8) & 0xff00) | ((w << 8) & 0xff0000) | (w << 24);
        out[4 * i + 0] = (uint8_t) (w >> 24);
        out[4 * i + 1] = (uint8_t) (w >> 16);
        out[4 * i + 2] = (uint8_t) (w >> 8);
        out[4 * i + 3] = (uint8_t) w;
    }
}

static int bytes_equal(const uint8_t *a, const uint8_t *b, uint32_t len) {
    uint8_t diff = 0;
    for (uint32_t i = 0; i < len; i++)
        diff |= a[i] ^ b[i];
    return diff == 0;
}

// Prima chiamata: calcola SHA-256("abc") con l'HMAC e prova i 4 ordini possibili
static int detect_digest_order(void) {
    static const uint8_t abc[3] = {'a', 'b', 'c'};
    dif_hmac_digest_t dg;
    uint8_t h[HL];

    rsa_oaep_hw_sha256(abc, sizeof(abc), &dg);
    for (uint32_t order = 0; order < 4; order++) {
        digest_to_bytes(&dg, h, order);
        if (bytes_equal(h, kHashAbc, HL)) {
            digest_order = (int32_t) order;
            return 0;
        }
    }
    return -1;
}

// SHA-256 con output nell'ordine standard dei byte (come hashlib.sha256().digest())
static void sha256(const uint8_t *data, uint32_t len, uint8_t out[HL]) {
    dif_hmac_digest_t dg;
    rsa_oaep_hw_sha256(data, len, &dg);
    digest_to_bytes(&dg, out, (uint32_t) digest_order);
}

// dst ^= MGF1-SHA256(seed, dst_len)
static void mgf1_xor(uint8_t *dst, uint32_t dst_len, const uint8_t *seed, uint32_t seed_len) {
    static uint8_t buf[RSA_OAEP_MAX_WORDS * 4 + 4];
    uint8_t h[HL];

    for (uint32_t i = 0; i < seed_len; i++)
        buf[i] = seed[i];

    for (uint32_t c = 0, off = 0; off < dst_len; c++, off += HL) {
        buf[seed_len + 0] = (uint8_t) (c >> 24);
        buf[seed_len + 1] = (uint8_t) (c >> 16);
        buf[seed_len + 2] = (uint8_t) (c >> 8);
        buf[seed_len + 3] = (uint8_t) c;
        sha256(buf, seed_len + 4, h);
        for (uint32_t i = 0; i < HL && off + i < dst_len; i++)
            dst[off + i] ^= h[i];
    }
}

int rsa_oaep_sha256_decode(const uint32_t *em_words, uint32_t rsa_words,
                           uint8_t *msg, uint32_t msg_max) {
    static uint8_t em[RSA_OAEP_MAX_WORDS * 4];
    uint32_t k = rsa_words * 4;

    if (rsa_words == 0 || rsa_words > RSA_OAEP_MAX_WORDS || k < 2 * HL + 2)
        return RSA_OAEP_ERR_PARAMS;
    if (digest_order < 0 && detect_digest_order() != 0)
        return RSA_OAEP_ERR_HASH;

    // parole little-endian (parola 0 = meno significativa) -> byte big-endian
    for (uint32_t j = 0; j < k; j++) {
        uint32_t b = k - 1 - j;
        em[j] = (uint8_t) (em_words[b / 4] >> (8 * (b % 4)));
    }

    // EM = 00 | maskedSeed (HL) | maskedDB (k - HL - 1)
    uint8_t *seed = em + 1;
    uint8_t *db = em + 1 + HL;
    uint32_t db_len = k - HL - 1;

    mgf1_xor(seed, HL, db, db_len);     // seed = maskedSeed ^ MGF1(maskedDB)
    mgf1_xor(db, db_len, seed, HL);     // DB   = maskedDB   ^ MGF1(seed)

    // DB = lHash | 00 .. 00 | 01 | M
    uint32_t bad = em[0];
    for (uint32_t i = 0; i < HL; i++)
        bad |= db[i] ^ kLHashEmpty[i];

    // Cerca il separatore 01 senza uscire prima dal ciclo
    uint32_t found = 0, idx = 0;
    for (uint32_t i = HL; i < db_len; i++) {
        uint32_t one = (db[i] == 0x01);
        uint32_t zero = (db[i] == 0x00);
        uint32_t take = (found ^ 1) & one;
        idx |= (0u - take) & i;
        bad |= (found ^ 1) & (zero ^ 1) & (one ^ 1);
        found |= one;
    }
    bad |= found ^ 1;

    // Un solo codice d'errore, qualunque controllo fallisca
    if (bad)
        return RSA_OAEP_ERR_DECRYPT;

    uint32_t len = db_len - idx - 1;
    if (len > msg_max)
        return RSA_OAEP_ERR_PARAMS;

    for (uint32_t i = 0; i < len; i++)
        msg[i] = db[idx + 1 + i];
    return (int) len;
}