#ifndef BEE2_PROVIDER_UTIL_H
#define BEE2_PROVIDER_UTIL_H

#include <stddef.h>
#include <openssl/params.h>

int bee2_secret_replace(unsigned char **destination,
                        size_t *destination_length,
                        const void *source,
                        size_t source_length);

/* Shared EVP metadata for the fixed-output BELT and BASH digests. */
const OSSL_PARAM *bee2_digest_gettable_params(void *provctx);
int bee2_digest_get_params(OSSL_PARAM params[], size_t output_size, size_t block_size);

#endif
