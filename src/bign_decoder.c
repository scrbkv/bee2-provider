/* Bridge BIGN PEM and DER objects into the OpenSSL decoder chain. */
#include "bign_asn1_internal.h"
#include "bign_der_frame.h"
#include <string.h>
#include <openssl/core_object.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/pem.h>

static int read_exact(BIO *bio, unsigned char *out, size_t len)
{
    while (len > 0) {
        size_t n = 0;

        if (!BIO_read_ex(bio, out, len, &n) || n == 0)
            return 0;
        out += n;
        len -= n;
    }
    return 1;
}

static int read_der_object(BIO *bio, unsigned char **out, size_t *len)
{
    unsigned char header[5];
    unsigned char *der = NULL;
    size_t headlen = 2, bodylen = 0, n = 0, i;
    unsigned int count;

    if (!BIO_read_ex(bio, header, 1, &n) || n == 0)
        return !BIO_should_retry(bio) && BIO_eof(bio) > 0;
    if (header[0] != 0x30 || !read_exact(bio, header + 1, 1))
        return 0;
    if (header[1] < 128) {
        bodylen = header[1];
    } else {
        count = header[1] & 127u;
        if (count == 0 || count > 3 ||
            !read_exact(bio, header + 2, count) || header[2] == 0)
            return 0;
        headlen += count;
        for (i = 0; i < count; ++i)
            bodylen = (bodylen << 8) | header[i + 2];
        if (bodylen < 128)
            return 0;
    }
    if (bodylen > BIGN_MAX_KEY_INPUT - headlen)
        return 0;
    der = OPENSSL_malloc(headlen + bodylen);
    if (der == NULL)
        return 0;
    memcpy(der, header, headlen);
    if (!read_exact(bio, der + headlen, bodylen)) {
        OPENSSL_clear_free(der, headlen + bodylen);
        return 0;
    }
    *out = der;
    *len = headlen + bodylen;
    return 1;
}

/* The generic OpenSSL decoder unwraps PBES2 before trying key decoders.
 * Intercept the Annex E scheme at that entry point, then resume the chain. */
typedef struct {
    OSSL_PASSPHRASE_CALLBACK *callback;
    void *argument;
} pem_password;

static int pem_pass(char *out, int size, int writing, void *argument)
{
    pem_password *password = argument;
    size_t n = 0;

    (void)writing;
    return size >= 0 && password->callback != NULL &&
        password->callback(out, (size_t)size, &n, NULL, password->argument) &&
        n <= (size_t)size ? (int)n : -1;
}

static int emit_der(OSSL_CALLBACK *cb, void *arg, int type, const char *structure,
                    const char *name, unsigned char *der, size_t length)
{
    OSSL_PARAM params[5], *p = params;

    *p++ = OSSL_PARAM_construct_int(OSSL_OBJECT_PARAM_TYPE, &type);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_OBJECT_PARAM_DATA, der, length);
    if (structure != NULL)
        *p++ = OSSL_PARAM_construct_utf8_string(OSSL_OBJECT_PARAM_DATA_STRUCTURE, (char *)structure, 0);
    if (name != NULL)
        *p++ = OSSL_PARAM_construct_utf8_string(OSSL_OBJECT_PARAM_DATA_TYPE, (char *)name, 0);
    *p = OSSL_PARAM_construct_end();
    return cb(params, arg);
}

static const char *der_structure(const unsigned char *der, size_t length)
{
    const unsigned char *p;
    X509_ALGOR *alg;
    const char *structure = NULL;

    if (!bign_der_sequence_body(der, length, &p) || p == der + length)
        return NULL;
    if (*p == V_ASN1_INTEGER) {
        ASN1_INTEGER *version = d2i_ASN1_INTEGER(NULL, &p, (long)(der + length - p));

        if (version != NULL && p < der + length && *p == (V_ASN1_CONSTRUCTED | V_ASN1_SEQUENCE))
            structure = "PrivateKeyInfo";
        ASN1_INTEGER_free(version);
        return structure;
    }
    alg = d2i_X509_ALGOR(NULL, &p, (long)(der + length - p));
    if (alg != NULL && p < der + length) {
        if (*p == V_ASN1_BIT_STRING)
            structure = "SubjectPublicKeyInfo";
        else if (*p == V_ASN1_OCTET_STRING)
            structure = "EncryptedPrivateKeyInfo";
    }
    X509_ALGOR_free(alg);
    return structure;
}

#define BIGN_MAX_PEM_TEXT (2u * BIGN_MAX_KEY_INPUT)

typedef struct {
    size_t count;
    int overflow;
} pem_limit;

static long limit_pem(BIO *bio, int op, const char *data, size_t len, int argi,
                      long argl, int ret, size_t *processed)
{
    pem_limit *limit = (pem_limit *)BIO_get_callback_arg(bio);

    (void)data;
    (void)len;
    (void)argi;
    (void)argl;
    if (op == BIO_CB_GETS && limit->count >= BIGN_MAX_PEM_TEXT)
        limit->overflow = 1;
    if (op == (BIO_CB_GETS | BIO_CB_RETURN) && ret > 0 && processed != NULL) {
        if (*processed > BIGN_MAX_PEM_TEXT - limit->count)
            limit->overflow = 1;
        else
            limit->count += *processed;
    }
    return limit->overflow ? 0 : ret;
}

static int bridge_decode(const bee2_bign_decoder_ctx_t *ctx, BIO *bio, int selection,
                         OSSL_CALLBACK *cb, void *arg,
                         OSSL_PASSPHRASE_CALLBACK *pw_cb, void *pw_cbarg)
{
    PKCS8_PRIV_KEY_INFO *plain = NULL;
    unsigned char *der = NULL, *clear_der = NULL;
    char *label = NULL, *header = NULL;
    const char *structure = NULL, *name = NULL;
    size_t length = 0, allocated = 0;
    int type = OSSL_OBJECT_PKEY, recognised = 0, n = 0, ok = 1;
    int marked = ERR_set_mark();

    if (ctx->kind == BIGN_DECODE_PEM) {
        long len = 0;
        pem_limit limit = {0};
        int read;

        BIO_set_callback_arg(bio, (char *)&limit);
        BIO_set_callback_ex(bio, limit_pem);
        read = PEM_read_bio(bio, &label, &header, &der, &len);
        BIO_set_callback_ex(bio, NULL);
        BIO_set_callback_arg(bio, NULL);
        if (len > 0)
            allocated = (size_t)len;
        if (limit.overflow || allocated > BIGN_MAX_KEY_INPUT) {
            ok = 0;
            goto end;
        }
        if (read <= 0 || len <= 0)
            goto end;
        if (strcmp(label, PEM_STRING_PKCS8) == 0)
            structure = "EncryptedPrivateKeyInfo";
        else if (strcmp(label, PEM_STRING_PKCS8INF) == 0)
            structure = "PrivateKeyInfo";
        else if (strcmp(label, PEM_STRING_PUBLIC) == 0)
            structure = "SubjectPublicKeyInfo";
        else if (strcmp(label, PEM_STRING_X509) == 0 ||
                 strcmp(label, PEM_STRING_X509_TRUSTED) == 0 ||
                 strcmp(label, PEM_STRING_X509_OLD) == 0)
            type = OSSL_OBJECT_CERT;
        else if (strcmp(label, PEM_STRING_X509_CRL) == 0)
            type = OSSL_OBJECT_CRL;
        else {
            char *suffix = strrchr(label, ' ');

            if (suffix != NULL && strcmp(suffix, " KEY") == 0) {
                *suffix = '\0';
                suffix = strrchr(label, ' ');
                if (suffix != NULL)
                    *suffix = '\0';
                name = label;
            } else if (suffix != NULL && strcmp(suffix, " PARAMETERS") == 0) {
                *suffix = '\0';
                name = label;
            }
            if (name == NULL)
                goto end;
            structure = "type-specific";
        }
        if (*header != '\0') {
            EVP_CIPHER_INFO cipher;
            pem_password password = {pw_cb, pw_cbarg};

            if (!PEM_get_EVP_CIPHER_INFO(header, &cipher) ||
                !PEM_do_header(&cipher, der, &len, pem_pass, &password) || len <= 0) {
                ok = 0;
                goto end;
            }
        }
        length = (size_t)len;
    } else {
        if (!read_der_object(bio, &der, &length) || length == 0)
            goto end;
        allocated = length;
        structure = der_structure(der, length);
        if (structure == NULL)
            type = OSSL_OBJECT_UNKNOWN;
    }
    if (structure != NULL && strcmp(structure, "EncryptedPrivateKeyInfo") == 0 &&
        (selection == 0 || (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0)) {
        plain = bee2_bign_stb_pbes2_decode(ctx, der, length, pw_cb, pw_cbarg, &recognised);
        if (recognised) {
            n = plain != NULL ? i2d_PKCS8_PRIV_KEY_INFO(plain, &clear_der) : 0;
            ok = n > 0;
            structure = "PrivateKeyInfo";
        }
    }
end:
    if (marked)
        ERR_pop_to_mark();
    else
        ERR_clear_error();
    if (ok && n > 0)
        ok = emit_der(cb, arg, type, structure, NULL, clear_der, (size_t)n);
    else if (ok && length != 0)
        ok = emit_der(cb, arg, type, structure, name, der, length);
    PKCS8_PRIV_KEY_INFO_free(plain);
    OPENSSL_clear_free(clear_der, n > 0 ? (size_t)n : 0);
    OPENSSL_clear_free(der, allocated);
    OPENSSL_free(header);
    OPENSSL_free(label);
    return ok;
}

int bee2_bign_asn1_decoder_decode(void *vctx, OSSL_CORE_BIO *in, int selection,
                                  OSSL_CALLBACK *data_cb, void *data_cbarg,
                                  OSSL_PASSPHRASE_CALLBACK *pw_cb, void *pw_cbarg)
{
    bee2_bign_decoder_ctx_t *ctx = vctx;
    unsigned char *der = NULL;
    size_t length = 0;
    BIO *bio;
    bee2_bign_key_t *key = NULL;
    int marked, decoded = 0, ok = 1;

    if (ctx == NULL || in == NULL || data_cb == NULL)
        return 0;
    bio = BIO_new_from_core_bio(ctx->libctx, in);
    if (bio == NULL)
        return 0;
    if (ctx->kind == BIGN_DECODE_PEM || ctx->kind == BIGN_DECODE_DER) {
        ok = bridge_decode(ctx, bio, selection, data_cb, data_cbarg, pw_cb, pw_cbarg);
        BIO_free(bio);
        return ok;
    }
    marked = ERR_set_mark();
    if (!read_der_object(bio, &der, &length) || length == 0)
        goto end;
    key = bee2_bign_key_new(NULL);
    if (key == NULL) {
        ok = 0;
        goto end;
    }
    decoded = ctx->kind == BIGN_DECODE_PRIVATE
                  ? bee2_bign_asn1_decode_pkcs8_der(der, length, NULL, key)
                  : bee2_bign_asn1_decode_spki_der(der, length, NULL, key);
end:
    if (marked)
        ERR_pop_to_mark();
    else
        ERR_clear_error();
    BIO_free(bio);
    OPENSSL_clear_free(der, length);

    if (decoded) {
        int object_type = OSSL_OBJECT_PKEY;
        char data_type[] = "bign";
        OSSL_PARAM params[] = {
            OSSL_PARAM_int(OSSL_OBJECT_PARAM_TYPE, &object_type),
            OSSL_PARAM_utf8_string(OSSL_OBJECT_PARAM_DATA_TYPE, data_type, sizeof(data_type)),
            OSSL_PARAM_octet_string(OSSL_OBJECT_PARAM_REFERENCE, &key, sizeof(key)),
            OSSL_PARAM_END
        };

        if (selection != 0 && !(selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY)) {
            OPENSSL_cleanse(key->priv, sizeof(key->priv));
            key->has_priv = 0;
        }
        ok = data_cb(params, data_cbarg);
    }
    bee2_bign_key_free(key);
    return ok;
}
