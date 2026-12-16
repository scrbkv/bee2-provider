#ifndef BEE2_PROVIDER_AEAD_UTIL_H
#define BEE2_PROVIDER_AEAD_UTIL_H

#include <openssl/core_dispatch.h>
#include <openssl/crypto.h>

static inline int bee2_aead_cipher(void *ctx,
                                 unsigned char *out,
                                 size_t *outl,
                                 size_t outsize,
                                 const unsigned char *in,
                                 size_t inl,
                                 OSSL_FUNC_cipher_update_fn *update,
                                 OSSL_FUNC_cipher_final_fn *final) {
    size_t written = 0, tail = 0;

    if (outl == NULL)
        return 0;
    *outl = 0;
    if ((inl != 0 && out == NULL) ||
        !update(ctx, out, &written, outsize, in, inl))
        return 0;
    if (!final(ctx, out != NULL ? out + written : NULL, &tail, outsize - written)) {
        /* If final fails, erase only what update wrote. */
        if (written != 0)
            OPENSSL_cleanse(out, written);
        return 0;
    }
    *outl = written + tail;
    return 1;
}

#endif
