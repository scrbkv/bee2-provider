/*
 * bash_digest.c — OpenSSL 3.x provider: BASH sponge hash (STB 34.101.77)
 *
 * The BASH hash function is parametrised by security level l.
 * Output size = 2*l bits. Bee2 names variants by security level:
 *
 *   bash_hash128  l=128  → 256-bit  (32-byte) output  BASH-256
 *   bash_hash192  l=192  → 384-bit  (48-byte) output  BASH-384
 *   bash_hash256  l=256  → 512-bit  (64-byte) output  BASH-512
 *
 * OIDs (STB 34.101.77):
 *   BASH-256  1.2.112.0.2.0.34.101.77.11
 *   BASH-384  1.2.112.0.2.0.34.101.77.12
 *   BASH-512  1.2.112.0.2.0.34.101.77.13
 *
 * Sponge state = 1536 bits.  Block (rate) sizes:
 *   l=128: capacity=256b  → rate=1280b = 160 bytes
 *   l=192: capacity=384b  → rate=1152b = 144 bytes
 *   l=256: capacity=512b  → rate=1024b = 128 bytes
 */

#include "bee2_backend.h"
#include "provider.h"
#include "provider_util.h"

/* ------------------------------------------------------------------ */
/*  Variant descriptors                                                 */
/* ------------------------------------------------------------------ */

typedef struct {
    size_t output_size; /* digest length in bytes */
    size_t block_size;  /* sponge rate in bytes   */
    size_t level;
} bash_variant_t;

/*
 * Variants named by security level (l), exposed as output-size based names.
 * bash_sec128 → BASH-256 (32-byte output)
 * bash_sec192 → BASH-384 (48-byte output)
 * bash_sec256 → BASH-512 (64-byte output)
 */
static const bash_variant_t bash_sec128 = {32, 160, 128};
static const bash_variant_t bash_sec192 = {48, 144, 192};
static const bash_variant_t bash_sec256 = {64, 128, 256};

/* ------------------------------------------------------------------ */
/*  Context                                                             */
/* ------------------------------------------------------------------ */

typedef struct {
    bash_hash_ctx_t backend_state;
    const bash_variant_t *var;
} bee2_bash_ctx_t;

/* ------------------------------------------------------------------ */
/*  Lifecycle                                                           */
/* ------------------------------------------------------------------ */

static void *bash_newctx(void *provctx, const bash_variant_t *var) {
    (void)provctx;
    bee2_bash_ctx_t *c = OPENSSL_malloc(sizeof(*c));
    if (!c)
        return NULL;
    c->var = var;
    bashHashStart(&c->backend_state, var->level);
    return c;
}

static void bash_freectx(void *vctx) {
    bee2_bash_ctx_t *c = vctx;
    OPENSSL_clear_free(c, sizeof(*c));
}

static void *bash_dupctx(void *vctx) {
    return OPENSSL_memdup(vctx, sizeof(bee2_bash_ctx_t));
}

/* variant-specific newctx wrappers */
static void *bash256_newctx(void *p) {
    return bash_newctx(p, &bash_sec128);
}
static void *bash384_newctx(void *p) {
    return bash_newctx(p, &bash_sec192);
}
static void *bash512_newctx(void *p) {
    return bash_newctx(p, &bash_sec256);
}

/* ------------------------------------------------------------------ */
/*  Hash operations                                                     */
/* ------------------------------------------------------------------ */

static int bash_init(void *vctx, const OSSL_PARAM params[]) {
    bee2_bash_ctx_t *c = vctx;
    (void)params;
    bashHashStart(&c->backend_state, c->var->level);
    return 1;
}

static int bash_update(void *vctx, const unsigned char *in, size_t inl) {
    bee2_bash_ctx_t *c = vctx;
    if (inl == 0)
        return 1;
    if (in == NULL)
        return 0;
    bashHashStepH(in, inl, &c->backend_state);
    return 1;
}

static int bash_final(void *vctx, unsigned char *out, size_t *outl, size_t outsz) {
    bee2_bash_ctx_t *c = vctx;
    if (out == NULL || outl == NULL || outsz < c->var->output_size)
        return 0;
    bashHashStepG(out, c->var->output_size, &c->backend_state);
    *outl = c->var->output_size;
    return 1;
}

/* Use Bee2's one-shot implementation without allocating a digest context. */
#define BASH_DIGEST_FN(OUTBITS, LEVEL) \
    static int bash##OUTBITS##_digest(void *provctx, \
                                      const unsigned char *in, \
                                      size_t inl, \
                                      unsigned char *out, \
                                      size_t *outl, \
                                      size_t outsz) { \
        (void)provctx; \
        if (out == NULL || outl == NULL || (in == NULL && inl != 0) || \
            outsz < OUTBITS / 8) \
            return 0; \
        if (bashHash(out, LEVEL, in, inl) != ERR_OK) \
            return 0; \
        *outl = OUTBITS / 8; \
        return 1; \
    }

BASH_DIGEST_FN(256, 128)
BASH_DIGEST_FN(384, 192)
BASH_DIGEST_FN(512, 256)

/* ------------------------------------------------------------------ */
/*  Algorithm parameters                                                */
/* ------------------------------------------------------------------ */

static int bash256_get_params(OSSL_PARAM p[]) {
    return bee2_digest_get_params(p, bash_sec128.output_size, bash_sec128.block_size);
}
static int bash384_get_params(OSSL_PARAM p[]) {
    return bee2_digest_get_params(p, bash_sec192.output_size, bash_sec192.block_size);
}
static int bash512_get_params(OSSL_PARAM p[]) {
    return bee2_digest_get_params(p, bash_sec256.output_size, bash_sec256.block_size);
}

/* ------------------------------------------------------------------ */
/*  Dispatch tables — named by OUTPUT size (not security level)         */
/* ------------------------------------------------------------------ */

#define BASH_DISPATCH(OUTBITS) \
    const OSSL_DISPATCH bee2_bash##OUTBITS##_functions[] = { \
        {OSSL_FUNC_DIGEST_NEWCTX, (void (*)(void))bash##OUTBITS##_newctx}, \
        {OSSL_FUNC_DIGEST_FREECTX, (void (*)(void))bash_freectx}, \
        {OSSL_FUNC_DIGEST_DUPCTX, (void (*)(void))bash_dupctx}, \
        {OSSL_FUNC_DIGEST_INIT, (void (*)(void))bash_init}, \
        {OSSL_FUNC_DIGEST_UPDATE, (void (*)(void))bash_update}, \
        {OSSL_FUNC_DIGEST_FINAL, (void (*)(void))bash_final}, \
        {OSSL_FUNC_DIGEST_DIGEST, (void (*)(void))bash##OUTBITS##_digest}, \
        {OSSL_FUNC_DIGEST_GET_PARAMS, (void (*)(void))bash##OUTBITS##_get_params}, \
        {OSSL_FUNC_DIGEST_GETTABLE_PARAMS, (void (*)(void))bee2_digest_gettable_params}, \
        {0, NULL}}

BASH_DISPATCH(256);
BASH_DISPATCH(384);
BASH_DISPATCH(512);
