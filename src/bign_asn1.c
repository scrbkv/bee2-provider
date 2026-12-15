/* BIGN domain parameters, keys and signature AlgorithmIdentifiers. */
#include "bign_asn1_internal.h"
#include "bign_der_frame.h"
#include "bee2_oids.h"
#include <limits.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/objects.h>

int bign_der_sequence_body(const unsigned char *data, size_t length,
                                  const unsigned char **body)
{
    const unsigned char *p = data;
    long body_length = 0;
    int tag = 0;
    int xclass = 0;
    int status;

    if (data == NULL || body == NULL || length == 0 ||
        length > BIGN_MAX_KEY_INPUT || length > LONG_MAX)
        return 0;

    status = ASN1_get_object(&p, &body_length, &tag, &xclass, (long)length);
    if ((status & 0x81) != 0 || (status & V_ASN1_CONSTRUCTED) == 0 ||
        tag != V_ASN1_SEQUENCE || xclass != V_ASN1_UNIVERSAL ||
        body_length < 0 || (size_t)body_length != (size_t)(data + length - p) ||
        ASN1_object_size(1, (int)body_length, V_ASN1_SEQUENCE) != (int)length)
        return 0;

    *body = p;
    return 1;
}


size_t bee2_bign_asn1_length(const ASN1_STRING *value)
{
#if OPENSSL_VERSION_NUMBER >= 0x40100000L
    return ASN1_STRING_get_length(value);
#else
    int n = ASN1_STRING_length(value);
    return n >= 0 ? (size_t)n : SIZE_MAX;
#endif
}

static int bign_asn1_string_set(ASN1_STRING *str, const unsigned char *data, int len) {
#if OPENSSL_VERSION_NUMBER >= 0x40100000L
    if (len < 0)
        return 0;
    return ASN1_STRING_set1_data(str, data, (size_t)len);
#else
    return ASN1_STRING_set(str, data, len);
#endif
}

/* Space for the explicit curve plus ASN.1 tags, lengths and cofactor. */
#define BIGN_EC_PARAMS_DER_MAX (sizeof(bign_params) + 96)

/* Bee2 encodes ECParameters. OpenSSL adds its optional cofactor. */
static size_t encode_curve(const bee2_bign_variant_t *variant, int cofactor,
                           unsigned char der[BIGN_EC_PARAMS_DER_MAX])
{
    bign_params params;
    const unsigned char *body;
    ASN1_INTEGER *one;
    size_t len = BIGN_EC_PARAMS_DER_MAX, body_len;
    int integer_len, total;
    unsigned char *p = der;

    if (!bee2_bign_curve_init_std(variant, &params) ||
        bignParamsEnc(der, &len, &params) != ERR_OK)
        return 0;
    if (!cofactor)
        return len;
    if (!bign_der_sequence_body(der, len, &body))
        return 0;
    body_len = (size_t)(der + len - body);
    one = ASN1_INTEGER_new();
    if (one == NULL || !ASN1_INTEGER_set(one, 1)) {
        ASN1_INTEGER_free(one);
        return 0;
    }
    integer_len = i2d_ASN1_INTEGER(one, NULL);
    total = integer_len > 0
        ? ASN1_object_size(1, (int)body_len + integer_len, V_ASN1_SEQUENCE) : 0;
    if (total <= 0 || (size_t)total > BIGN_EC_PARAMS_DER_MAX) {
        ASN1_INTEGER_free(one);
        return 0;
    }
    memmove(der + total - body_len - integer_len, body, body_len);
    ASN1_put_object(&p, 1, (int)body_len + integer_len, V_ASN1_SEQUENCE, V_ASN1_UNIVERSAL);
    p += body_len;
    integer_len = i2d_ASN1_INTEGER(one, &p);
    ASN1_INTEGER_free(one);
    return integer_len > 0 ? (size_t)total : 0;
}

int bee2_bign_asn1_oid_equals(const ASN1_OBJECT *obj, const char *oid)
{
    char buf[80];
    int n = obj != NULL ? OBJ_obj2txt(buf, sizeof(buf), obj, 1) : 0;

    return n > 0 && n < (int)sizeof(buf) && strcmp(buf, oid) == 0;
}

/* The provider exposes the three standard curves. Match their canonical
 * explicit parameters in both legal forms, with and without cofactor. */
static const bee2_bign_variant_t *variant_from_alg_params(
    int type, const void *value, int *explicit_encoding, int *cofactor_encoding)
{
    const bee2_bign_variant_t *variants[] = {
        bee2_bign_variant_256(), bee2_bign_variant_384(), bee2_bign_variant_512()
    };
    size_t i;

    *explicit_encoding = 0;
    *cofactor_encoding = 0;
    if (value == NULL)
        return NULL;
    for (i = 0; i < sizeof(variants) / sizeof(variants[0]); ++i) {
        const bee2_bign_variant_t *variant = variants[i];

        if (type == V_ASN1_OBJECT && bee2_bign_asn1_oid_equals(value, variant->curve_oid))
            return variant;
        if (type == V_ASN1_SEQUENCE) {
            const unsigned char *data = ASN1_STRING_get0_data(value);
            size_t length = bee2_bign_asn1_length(value);
            unsigned char der[BIGN_EC_PARAMS_DER_MAX];
            int cofactor;

            if (data == NULL || length > sizeof(der))
                return NULL;
            for (cofactor = 0; cofactor <= 1; ++cofactor) {
                size_t n = encode_curve(variant, cofactor, der);

                if (n != 0 && n == length && memcmp(data, der, length) == 0) {
                    *explicit_encoding = 1;
                    *cofactor_encoding = cofactor;
                    return variant;
                }
            }
        }
    }
    return NULL;
}

static ASN1_STRING *encode_explicit_domain_params(const bee2_bign_variant_t *variant,
                                                   int cofactor)
{
    unsigned char der[BIGN_EC_PARAMS_DER_MAX];
    size_t length = encode_curve(variant, cofactor, der);
    ASN1_STRING *sequence = length != 0 ? ASN1_STRING_type_new(V_ASN1_SEQUENCE) : NULL;

    if (sequence != NULL && !bign_asn1_string_set(sequence, der, (int)length)) {
        ASN1_STRING_free(sequence);
        sequence = NULL;
    }
    return sequence;
}

static int bign_encode_algorithm_params(const bee2_bign_variant_t *variant,
                                        int explicit_params, int cofactor,
                                        int *parameter_type, void **parameter_value)
{
    if (explicit_params) {
        *parameter_type = V_ASN1_SEQUENCE;
        *parameter_value = encode_explicit_domain_params(variant, cofactor);
    } else {
        *parameter_type = V_ASN1_OBJECT;
        *parameter_value = OBJ_txt2obj(variant->curve_oid, 1);
    }
    return *parameter_value != NULL;
}

static void bign_free_algorithm_params(int parameter_type, void *parameter_value)
{
    if (parameter_type == V_ASN1_OBJECT)
        ASN1_OBJECT_free(parameter_value);
    else if (parameter_type == V_ASN1_SEQUENCE)
        ASN1_STRING_free(parameter_value);
}

/* PKCS#8 construction is shared by key encoding and STB scalar unwrap. */
PKCS8_PRIV_KEY_INFO *bee2_bign_asn1_make_pkcs8(const unsigned char *scalar,
                                            const bee2_bign_variant_t *variant,
                                            int explicit_params, int cofactor)
{
    PKCS8_PRIV_KEY_INFO *p8 = NULL;
    ASN1_OBJECT *alg = NULL;
    void *parameters = NULL;
    unsigned char *priv = NULL;
    size_t priv_len;
    int parameter_type = V_ASN1_UNDEF;

    priv_len = bee2_bign_priv_len(variant);
    priv = OPENSSL_memdup(scalar, priv_len);
    p8 = PKCS8_PRIV_KEY_INFO_new();
    alg = OBJ_txt2obj(BEE2_OID_BIGN_PUBKEY, 1);
    if (priv == NULL || p8 == NULL || alg == NULL ||
        !bign_encode_algorithm_params(variant, explicit_params, cofactor,
                                      &parameter_type, &parameters) ||
        !PKCS8_pkey_set0(p8, alg, 0, parameter_type, parameters,
                         priv, (int)priv_len)) {
        PKCS8_PRIV_KEY_INFO_free(p8);
        p8 = NULL;
    } else {
        alg = NULL;
        parameters = NULL;
        priv = NULL;
    }
    ASN1_OBJECT_free(alg);
    bign_free_algorithm_params(parameter_type, parameters);
    OPENSSL_clear_free(priv, priv_len);
    return p8;
}

PKCS8_PRIV_KEY_INFO *bee2_bign_asn1_pkcs8(const bee2_bign_key_t *key)
{
    if (key == NULL || key->variant == NULL || !key->has_priv)
        return NULL;
    return bee2_bign_asn1_make_pkcs8(key->priv, key->variant, key->encode_explicit, key->encode_cofactor);
}

static int decode_pkcs8_info(PKCS8_PRIV_KEY_INFO *p8,
                             const bee2_bign_variant_t *expected, bee2_bign_key_t *key) {
    const ASN1_OBJECT *alg = NULL;
    const unsigned char *priv = NULL;
    const X509_ALGOR *palg = NULL;
    const void *pval = NULL;
    const bee2_bign_variant_t *variant;
    int priv_len = 0, ptype = 0;
    size_t need;

    if (!p8 || !key || !PKCS8_pkey_get0(&alg, &priv, &priv_len, &palg, p8) ||
        !bee2_bign_asn1_oid_equals(alg, BEE2_OID_BIGN_PUBKEY))
        return 0;
    X509_ALGOR_get0(NULL, &ptype, &pval, palg);
    variant = variant_from_alg_params(ptype, pval, &key->encode_explicit, &key->encode_cofactor);
    if (!variant || (expected && variant != expected))
        return 0;
    need = bee2_bign_priv_len(variant);
    if (priv == NULL || priv_len != (int)need)
        return 0;

    key->variant = variant;
    memcpy(key->priv, priv, need);
    key->has_priv = 1;
    if (!bee2_bign_derive_pubkey(variant, key->pub, key->priv))
        return 0;
    key->has_pub = 1;
    return 1;
}

int bee2_bign_asn1_decode_pkcs8_der(const unsigned char *buf, size_t len,
                            const bee2_bign_variant_t *expected, bee2_bign_key_t *key) {
    const unsigned char *p = buf;
    PKCS8_PRIV_KEY_INFO *p8;
    ASN1_INTEGER *version;
    int ok = 0;

    if (!key || !bign_der_sequence_body(buf, len, &p))
        return 0;
    /* The STB BIGN key format uses PrivateKeyInfo version zero. Reject
     * OneAsymmetricKey v1 rather than silently ignoring its public key. */
    version = d2i_ASN1_INTEGER(NULL, &p, (long)(buf + len - p));
    if (version == NULL)
        return 0;
    ok = ASN1_INTEGER_get(version) == 0;
    ASN1_INTEGER_free(version);
    if (!ok)
        return 0;
    ok = 0;
    p = buf;
    p8 = d2i_PKCS8_PRIV_KEY_INFO(NULL, &p, (long)len);
    if (!p8)
        return 0;
    if (p == buf + len)
        ok = decode_pkcs8_info(p8, expected, key);
    PKCS8_PRIV_KEY_INFO_free(p8);
    return ok;
}

/* Read exactly one bounded DER object from a nonseekable core BIO. */
X509_PUBKEY *bee2_bign_asn1_spki(const bee2_bign_key_t *key)
{
    X509_PUBKEY *spki;
    ASN1_OBJECT *algorithm;
    void *parameters = NULL;
    unsigned char *pub;
    size_t length;
    int type = V_ASN1_UNDEF;

    if (key == NULL || key->variant == NULL || (!key->has_pub && !key->has_priv))
        return NULL;
    length = bee2_bign_pub_len(key->variant);
    pub = OPENSSL_malloc(length);
    spki = X509_PUBKEY_new();
    algorithm = OBJ_txt2obj(BEE2_OID_BIGN_PUBKEY, 1);
    if (pub == NULL || spki == NULL || algorithm == NULL ||
        !bign_encode_algorithm_params(key->variant, key->encode_explicit,
                                      key->encode_cofactor, &type, &parameters))
        goto end;
    if (key->has_pub)
        memcpy(pub, key->pub, length);
    else if (!bee2_bign_derive_pubkey(key->variant, pub, key->priv))
        goto end;
    if (X509_PUBKEY_set0_param(spki, algorithm, type, parameters, pub, (int)length))
        return spki;
end:
    X509_PUBKEY_free(spki);
    ASN1_OBJECT_free(algorithm);
    bign_free_algorithm_params(type, parameters);
    OPENSSL_free(pub);
    return NULL;
}

int bee2_bign_asn1_decode_spki_der(const unsigned char *buf,
                           size_t len,
                           const bee2_bign_variant_t *expected,
                           bee2_bign_key_t *key) {
    const unsigned char *p = buf;

    X509_ALGOR *alg = NULL;
    ASN1_BIT_STRING *bit = NULL;
    const ASN1_OBJECT *aobj = NULL;
    int ptype = 0;
    const void *pval = NULL;
    const bee2_bign_variant_t *variant = NULL;
    const unsigned char *pub = NULL;
    size_t pub_len;
    int ok = 0;

    if (!key || !bign_der_sequence_body(buf, len, &p))
        return 0;

    const unsigned char *seq_end = buf + len;

    alg = d2i_X509_ALGOR(NULL, &p, (long)(seq_end - p));
    if (!alg)
        goto cleanup;

    bit = d2i_ASN1_BIT_STRING(NULL, &p, (long)(seq_end - p));
    if (!bit || p != seq_end)
        goto cleanup;
#if OPENSSL_VERSION_MAJOR >= 4
    size_t bit_bytes = 0;
    int unused_bits = 0;
    if (!ASN1_BIT_STRING_get_length(bit, &bit_bytes, &unused_bits) ||
        unused_bits != 0 || bit_bytes > INT_MAX)
        goto cleanup;
#else
    if ((bit->flags & ASN1_STRING_FLAG_BITS_LEFT) != 0 &&
        (bit->flags & 7) != 0)
        goto cleanup;
#endif

    X509_ALGOR_get0(&aobj, &ptype, &pval, alg);
    if (!bee2_bign_asn1_oid_equals(aobj, BEE2_OID_BIGN_PUBKEY))
        goto cleanup;

    variant = variant_from_alg_params(ptype, pval, &key->encode_explicit, &key->encode_cofactor);
    if (!variant)
        goto cleanup;
    if (expected && expected != variant)
        goto cleanup;

    pub = ASN1_STRING_get0_data((const ASN1_STRING *)bit);
    pub_len = bee2_bign_asn1_length((const ASN1_STRING *)bit);
    if (!pub || pub_len != bee2_bign_pub_len(variant))
        goto cleanup;

    key->variant = variant;
    memcpy(key->pub, pub, pub_len);
    key->has_pub = 1;
    ok = bee2_bign_key_validate_public(key);

cleanup:
    ASN1_BIT_STRING_free(bit);
    X509_ALGOR_free(alg);
    return ok;
}


int bee2_bign_asn1_resolve_hash_oid(const EVP_MD *md, const char *mdname,
                                    const char *known, char *oid, size_t size) {
    const ASN1_OBJECT *obj;
    ASN1_OBJECT *parsed = NULL;
    int nid, length;

    if (known) {
        size_t n = strlen(known);
        if (n >= size)
            return 0;
        memcpy(oid, known, n + 1);
        return 1;
    }
    nid = EVP_MD_get_type(md);
    obj = nid == NID_undef ? NULL : OBJ_nid2obj(nid);
    if (!obj)
        obj = parsed = OBJ_txt2obj(mdname, 1);
    if (!obj)
        return 0;
    length = OBJ_obj2txt(oid, (int)size, obj, 1);
    ASN1_OBJECT_free(parsed);
    return length > 0 && (size_t)length < size;
}


int bee2_bign_asn1_set_alg(X509_ALGOR *alg, const char *oid, int type, void *value)
{
    ASN1_OBJECT *obj = OBJ_txt2obj(oid, 1);

    if (obj == NULL || !X509_ALGOR_set0(alg, obj, type, value)) {
        ASN1_OBJECT_free(obj);
        return 0;
    }
    return 1;
}

int bee2_bign_asn1_build_algid(const char *oid, const char *hash_oid,
                               unsigned char *buf, size_t buf_len, size_t *out_len)
{
    X509_ALGOR *alg = NULL;
    ASN1_OBJECT *parameter = NULL;
    int length, ok;

    if (oid == NULL || buf == NULL || out_len == NULL)
        return 0;
    alg = X509_ALGOR_new();
    if (alg == NULL || (hash_oid != NULL && (parameter = OBJ_txt2obj(hash_oid, 1)) == NULL) ||
        !bee2_bign_asn1_set_alg(alg, oid, parameter != NULL ? V_ASN1_OBJECT : V_ASN1_NULL, parameter)) {
        ASN1_OBJECT_free(parameter);
        X509_ALGOR_free(alg);
        return 0;
    }
    length = i2d_X509_ALGOR(alg, NULL);
    ok = length > 0 && (size_t)length <= buf_len && i2d_X509_ALGOR(alg, &buf) == length;
    if (ok)
        *out_len = (size_t)length;
    X509_ALGOR_free(alg);
    return ok;
}
