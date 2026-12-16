/* BASH security levels 128, 192 and 256 produce 256-, 384- and 512-bit digests. */

#include "bee2_backend.h"
#include "provider.h"
#include "provider_util.h"

typedef struct {
    size_t output_size; /* digest length in bytes */
    size_t block_size;  /* sponge rate in bytes   */
    size_t level;
} bash_variant_t;

typedef struct {
    bash_hash_ctx_t backend_state;
    const bash_variant_t *var;
} bee2_bash_ctx_t;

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

static int bash_digest(const bash_variant_t *var,
                       const unsigned char *in, size_t inl,
                       unsigned char *out, size_t *outl, size_t outsz) {
    if (out == NULL || outl == NULL || (in == NULL && inl != 0) ||
        outsz < var->output_size)
        return 0;
    if (bashHash(out, var->level, in, inl) != ERR_OK)
        return 0;
    *outl = var->output_size;
    return 1;
}

#define BASH_VARIANT(OUTBITS, RATE) \
    static const bash_variant_t bash##OUTBITS##_variant = { \
        (OUTBITS) / 8, (RATE), (OUTBITS) / 2}; \
    static void *bash##OUTBITS##_newctx(void *provctx) { \
        return bash_newctx(provctx, &bash##OUTBITS##_variant); \
    } \
    static int bash##OUTBITS##_get_params(OSSL_PARAM params[]) { \
        const bash_variant_t *var = &bash##OUTBITS##_variant; \
        return bee2_digest_get_params(params, var->output_size, var->block_size); \
    } \
    static int bash##OUTBITS##_digest(void *provctx, \
                                     const unsigned char *in, size_t inl, \
                                     unsigned char *out, size_t *outl, size_t outsz) { \
        (void)provctx; \
        return bash_digest(&bash##OUTBITS##_variant, in, inl, out, outl, outsz); \
    } \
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

BASH_VARIANT(256, 160);
BASH_VARIANT(384, 144);
BASH_VARIANT(512, 128);
