#ifndef BEE2_PROVIDER_UTIL_H
#define BEE2_PROVIDER_UTIL_H

#include <stddef.h>
#include <openssl/params.h>

/* Compare ASCII algorithm names without depending on the process locale. */
int bee2_ascii_casecmp(const char *left, const char *right);
int bee2_ascii_ncasecmp(const char *left, const char *right, size_t count);

int bee2_secret_replace(unsigned char **destination,
                        size_t *destination_length,
                        const void *source,
                        size_t source_length);

/* Shared EVP metadata for the fixed-output BELT and BASH digests. */
const OSSL_PARAM *bee2_digest_gettable_params(void *provctx);
int bee2_digest_get_params(OSSL_PARAM params[], size_t output_size, size_t block_size);

#endif
