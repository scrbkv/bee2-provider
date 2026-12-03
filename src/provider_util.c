#include "provider_util.h"

#include <openssl/core_names.h>
#include <openssl/crypto.h>

int bee2_secret_replace(unsigned char **destination,
                        size_t *destination_length,
                        const void *source,
                        size_t source_length) {
    unsigned char *replacement = NULL;

    if (source == NULL && source_length != 0)
        return 0;

    if (source_length != 0) {
        replacement = OPENSSL_memdup(source, source_length);
        if (replacement == NULL)
            return 0;
    }

    OPENSSL_clear_free(*destination, *destination_length);
    *destination = replacement;
    *destination_length = source_length;
    return 1;
}


const OSSL_PARAM *bee2_digest_gettable_params(void *provctx) {
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_size_t(OSSL_DIGEST_PARAM_SIZE, NULL),
        OSSL_PARAM_size_t(OSSL_DIGEST_PARAM_BLOCK_SIZE, NULL),
        OSSL_PARAM_int(OSSL_DIGEST_PARAM_XOF, NULL),
        OSSL_PARAM_END
    };
    (void)provctx;
    return params;
}

int bee2_digest_get_params(OSSL_PARAM params[], size_t output_size, size_t block_size) {
    OSSL_PARAM *p = OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_SIZE);
    if (p && !OSSL_PARAM_set_size_t(p, output_size))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_BLOCK_SIZE);
    if (p && !OSSL_PARAM_set_size_t(p, block_size))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_XOF);
    return p == NULL || OSSL_PARAM_set_int(p, 0);
}
