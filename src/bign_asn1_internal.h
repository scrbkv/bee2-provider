#ifndef BEE2_PROVIDER_BIGN_ASN1_INTERNAL_H
#define BEE2_PROVIDER_BIGN_ASN1_INTERNAL_H

#include "bign_asn1.h"

size_t bee2_bign_asn1_length(const ASN1_STRING *value);
int bee2_bign_asn1_oid_equals(const ASN1_OBJECT *obj, const char *oid);
int bee2_bign_asn1_set_alg(X509_ALGOR *alg, const char *oid, int type, void *value);
PKCS8_PRIV_KEY_INFO *bee2_bign_asn1_make_pkcs8(const unsigned char *scalar,
    const bee2_bign_variant_t *variant, int explicit_params, int cofactor);
PKCS8_PRIV_KEY_INFO *bee2_bign_stb_pbes2_decode(const bee2_bign_decoder_ctx_t *ctx,
    const unsigned char *der, size_t length, OSSL_PASSPHRASE_CALLBACK *pw_cb,
    void *pw_cbarg, int *recognised);

#endif
