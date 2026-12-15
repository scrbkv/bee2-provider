/* STB 34.101.45 Annex E EncryptedPrivateKeyInfo. */
#include "bign_asn1_internal.h"
#include "bign_der_frame.h"
#include "bign_stb_pbes2.h"
#include "bee2_oids.h"
#include "provider.h"
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/pem.h>
#include <openssl/rand.h>

#define BEE2_OID_PBES2 "1.2.840.113549.1.5.13"
#define BEE2_OID_PBKDF2 "1.2.840.113549.1.5.12"

static int pack_algorithm(X509_ALGOR *alg, const char *oid,
                          const void *value, const ASN1_ITEM *item)
{
    ASN1_STRING *packed = ASN1_item_pack((void *)value, item, NULL);

    if (packed == NULL || !bee2_bign_asn1_set_alg(alg, oid, V_ASN1_SEQUENCE, packed)) {
        ASN1_STRING_free(packed);
        return 0;
    }
    return 1;
}

X509_SIG *bee2_stb_pbes2_protect(const unsigned char *scalar, size_t scalar_len,
                               const unsigned char *password, size_t password_len,
                               unsigned int iterations, size_t salt_len, OSSL_LIB_CTX *libctx)
{
    PBKDF2PARAM *kdf = NULL;
    PBE2PARAM *pbe = NULL;
    X509_SIG *encrypted = NULL;
    X509_ALGOR *alg;
    ASN1_OCTET_STRING *ciphertext;
    unsigned char *salt = NULL;
    unsigned char key[32], wrapped[80];
    int length, ok = 0;

    if (scalar == NULL || (password == NULL && password_len != 0) ||
        (scalar_len != 32 && scalar_len != 48 && scalar_len != 64) ||
        iterations == 0 || iterations > INT_MAX || salt_len >= BIGN_MAX_KEY_INPUT)
        return NULL;
    if (salt_len != 0) {
        salt = OPENSSL_malloc(salt_len);
        if (salt == NULL || RAND_bytes_ex(libctx, salt, salt_len, 0) != 1)
            goto end;
    }
    kdf = PBKDF2PARAM_new();
    pbe = PBE2PARAM_new();
    encrypted = X509_SIG_new();
    if (kdf == NULL || pbe == NULL || encrypted == NULL)
        goto end;
    kdf->keylength = ASN1_INTEGER_new();
    kdf->prf = X509_ALGOR_new();
    if (kdf->keylength == NULL || kdf->prf == NULL ||
        !ASN1_TYPE_set_octetstring(kdf->salt, salt, (int)salt_len) ||
        !ASN1_INTEGER_set(kdf->iter, iterations) ||
        !ASN1_INTEGER_set(kdf->keylength, sizeof(key)) ||
        !bee2_bign_asn1_set_alg(kdf->prf, BEE2_OID_HMAC_HBELT, V_ASN1_NULL, NULL) ||
        !pack_algorithm(pbe->keyfunc, BEE2_OID_PBKDF2, kdf, ASN1_ITEM_rptr(PBKDF2PARAM)) ||
        !bee2_bign_asn1_set_alg(pbe->encryption, BEE2_OID_BELT_KWP, V_ASN1_NULL, NULL))
        goto end;
    X509_SIG_getm(encrypted, &alg, &ciphertext);
    memset(wrapped, 0, sizeof(wrapped));
    if (!pack_algorithm(alg, BEE2_OID_PBES2, pbe, ASN1_ITEM_rptr(PBE2PARAM)) ||
        !ASN1_OCTET_STRING_set(ciphertext, wrapped, (int)(scalar_len + 16)))
        goto end;
    length = i2d_X509_SIG(encrypted, NULL);
    if (length <= 0 || (size_t)length > BIGN_MAX_KEY_INPUT ||
        !bee2_pbkdf2(libctx, key, password, password_len, salt, salt_len, iterations) ||
        beltKWPWrap(wrapped, scalar, scalar_len, NULL, key, sizeof(key)) != ERR_OK ||
        !ASN1_OCTET_STRING_set(ciphertext, wrapped, (int)(scalar_len + 16)))
        goto end;
    ok = 1;
end:
    OPENSSL_clear_free(salt, salt_len);
    OPENSSL_cleanse(key, sizeof(key));
    OPENSSL_cleanse(wrapped, sizeof(wrapped));
    PBKDF2PARAM_free(kdf);
    PBE2PARAM_free(pbe);
    if (!ok) {
        X509_SIG_free(encrypted);
        encrypted = NULL;
    }
    return encrypted;
}

static const ASN1_STRING *algorithm_sequence(const X509_ALGOR *alg, const char *oid)
{
    const ASN1_OBJECT *object;
    const void *value;
    int type;

    X509_ALGOR_get0(&object, &type, &value, alg);
    return type == V_ASN1_SEQUENCE && bee2_bign_asn1_oid_equals(object, oid) ? value : NULL;
}

static int algorithm_null(const X509_ALGOR *alg, const char *oid)
{
    const ASN1_OBJECT *object;
    int type;

    X509_ALGOR_get0(&object, &type, NULL, alg);
    return type == V_ASN1_NULL && bee2_bign_asn1_oid_equals(object, oid);
}

static ASN1_VALUE *unpack_sequence_exact(const ASN1_STRING *encoded, const ASN1_ITEM *item)
{
    const unsigned char *start, *p;
    size_t length;
    ASN1_VALUE *value;

    if (encoded == NULL)
        return NULL;
    start = p = ASN1_STRING_get0_data(encoded);
    length = bee2_bign_asn1_length(encoded);
    if (!bign_der_sequence_body(start, length, &p))
        return NULL;
    p = start;
    value = ASN1_item_d2i(NULL, &p, (long)length, item);
    if (p != start + length) {
        ASN1_item_free(value, item);
        return NULL;
    }
    return value;
}

/* Identify the scheme before rejecting malformed parameters or prompting. */
static PBE2PARAM *parse_stb_pbes2(const X509_SIG *encrypted, int *recognised)
{
    const X509_ALGOR *alg;
    const ASN1_OBJECT *scheme;
    const ASN1_STRING *encoded;
    const unsigned char *start, *p;
    size_t length;
    PBE2PARAM *pbe;

    *recognised = 0;
    if (encrypted == NULL)
        return NULL;
    X509_SIG_get0(encrypted, &alg, NULL);
    encoded = algorithm_sequence(alg, BEE2_OID_PBES2);
    if (encoded == NULL)
        return NULL;
    start = p = ASN1_STRING_get0_data(encoded);
    length = bee2_bign_asn1_length(encoded);
    if (start == NULL || length == 0 || length > BIGN_MAX_KEY_INPUT)
        return NULL;
    pbe = (PBE2PARAM *)ASN1_item_d2i(NULL, &p, (long)length, ASN1_ITEM_rptr(PBE2PARAM));
    if (pbe != NULL) {
        X509_ALGOR_get0(&scheme, NULL, NULL, pbe->encryption);
        *recognised = bee2_bign_asn1_oid_equals(scheme, BEE2_OID_BELT_KWP);
        if (!*recognised || p != start + length || !bign_der_sequence_body(start, length, &p)) {
            PBE2PARAM_free(pbe);
            pbe = NULL;
        }
    }
    return pbe;
}

#ifdef BEE2_TEST_PBES2_INTERNALS
int bee2_stb_pbes2_is_stb(const X509_SIG *encrypted)
{
    int recognised;
    PBE2PARAM *pbe = parse_stb_pbes2(encrypted, &recognised);

    PBE2PARAM_free(pbe);
    return recognised;
}
#endif

static PKCS8_PRIV_KEY_INFO *unprotect(const X509_SIG *encrypted, const PBE2PARAM *pbe,
                                     const unsigned char *password, size_t password_len,
                                     unsigned int max_iterations, OSSL_LIB_CTX *libctx)
{
    const ASN1_OCTET_STRING *ciphertext, *salt;
    PBKDF2PARAM *kdf;
    PKCS8_PRIV_KEY_INFO *p8 = NULL;
    const bee2_bign_variant_t *variant;
    unsigned char key[32], scalar[64];
    size_t wrapped_len, salt_len;
    uint64_t iterations;

    if (pbe == NULL || (password == NULL && password_len != 0) ||
        !algorithm_null(pbe->encryption, BEE2_OID_BELT_KWP))
        return NULL;
    X509_SIG_get0(encrypted, NULL, &ciphertext);
    wrapped_len = bee2_bign_asn1_length(ciphertext);
    switch (wrapped_len) {
    case 48: variant = bee2_bign_variant_256(); break;
    case 64: variant = bee2_bign_variant_384(); break;
    case 80: variant = bee2_bign_variant_512(); break;
    default: return NULL;
    }
    kdf = (PBKDF2PARAM *)unpack_sequence_exact(algorithm_sequence(pbe->keyfunc, BEE2_OID_PBKDF2),
                                               ASN1_ITEM_rptr(PBKDF2PARAM));
    if (kdf == NULL)
        return NULL;
    if (!ASN1_INTEGER_get_uint64(&iterations, kdf->iter) ||
        iterations == 0 || iterations > max_iterations ||
        kdf->prf == NULL || !algorithm_null(kdf->prf, BEE2_OID_HMAC_HBELT) ||
        (kdf->keylength != NULL && ASN1_INTEGER_get(kdf->keylength) != sizeof(key)) ||
        ASN1_TYPE_get(kdf->salt) != V_ASN1_OCTET_STRING)
        goto end;
    salt = kdf->salt->value.octet_string;
    salt_len = bee2_bign_asn1_length(salt);
    if (salt_len <= BIGN_MAX_KEY_INPUT &&
        bee2_pbkdf2(libctx, key, password, password_len,
                    ASN1_STRING_get0_data(salt), salt_len, (size_t)iterations) &&
        beltKWPUnwrap(scalar, ASN1_STRING_get0_data(ciphertext), wrapped_len,
                      NULL, key, sizeof(key)) == ERR_OK)
        p8 = bee2_bign_asn1_make_pkcs8(scalar, variant, 0, 0);
end:
    OPENSSL_cleanse(key, sizeof(key));
    OPENSSL_cleanse(scalar, sizeof(scalar));
    PBKDF2PARAM_free(kdf);
    return p8;
}

#ifdef BEE2_TEST_PBES2_INTERNALS
PKCS8_PRIV_KEY_INFO *bee2_stb_pbes2_decrypt(const X509_SIG *encrypted,
                                            const unsigned char *password,
                                            size_t password_len, unsigned int max_iterations,
                                            int *recognised)
{
    PBE2PARAM *pbe;
    PKCS8_PRIV_KEY_INFO *p8;

    if (recognised == NULL)
        return NULL;
    pbe = parse_stb_pbes2(encrypted, recognised);
    p8 = unprotect(encrypted, pbe, password, password_len, max_iterations, NULL);
    PBE2PARAM_free(pbe);
    return p8;
}
#endif

PKCS8_PRIV_KEY_INFO *bee2_bign_stb_pbes2_decode(const bee2_bign_decoder_ctx_t *ctx,
                            const unsigned char *der, size_t length,
                            OSSL_PASSPHRASE_CALLBACK *pw_cb, void *pw_cbarg,
                            int *recognised)
{
    const unsigned char *p = der;
    X509_SIG *encrypted;
    PBE2PARAM *pbe;
    PKCS8_PRIV_KEY_INFO *p8 = NULL;
    char password[PEM_BUFSIZE];
    size_t password_len = 0;

    encrypted = d2i_X509_SIG(NULL, &p, (long)length);
    if (encrypted == NULL)
        return NULL;
    pbe = parse_stb_pbes2(encrypted, recognised);
    if (pbe != NULL && p == der + length && pw_cb != NULL &&
        pw_cb(password, sizeof(password), &password_len, NULL, pw_cbarg) &&
        password_len <= sizeof(password)) {
        p8 = unprotect(encrypted, pbe, (const unsigned char *)password,
                       password_len, ctx->max_pbkdf2_iterations, ctx->libctx);
    }
    OPENSSL_cleanse(password, sizeof(password));
    PBE2PARAM_free(pbe);
    X509_SIG_free(encrypted);
    return p8;
}
