#include "bee2_backend.h"
#include "provider.h"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/kdf.h>
#include <openssl/provider.h>

int bee2_pbkdf2(OSSL_LIB_CTX *libctx, unsigned char key[32],
                const unsigned char *password, size_t password_len,
                const unsigned char *salt, size_t salt_len, size_t iterations)
{
    char digest[] = "belt-hash";
    char properties[] = "provider=bee2";
    unsigned char empty = 0;
    uint64_t iter = iterations;
    int pkcs5 = 1;
    EVP_KDF *kdf;
    EVP_KDF_CTX *ctx;
    int ok;

    /* Short salts and low iteration counts are part of the existing EVP
     * contract. The STB key encoder applies its own Annex E limits. */
    const OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_PROPERTIES, properties, 0),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_PASSWORD,
                                password_len ? (void *)password : &empty, password_len),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SALT,
                                salt_len ? (void *)salt : &empty, salt_len),
        OSSL_PARAM_uint64(OSSL_KDF_PARAM_ITER, &iter),
        OSSL_PARAM_int(OSSL_KDF_PARAM_PKCS5, &pkcs5),
        OSSL_PARAM_END
    };

    /* BELT-PBKDF also works in contexts deliberately loading Bee2 alone. */
    if (!OSSL_PROVIDER_available(libctx, "default"))
        return beltPBKDF2(key, password, password_len, iterations, salt, salt_len) == ERR_OK;

    kdf = EVP_KDF_fetch(libctx, "PBKDF2", "provider=default");
    ctx = kdf != NULL ? EVP_KDF_CTX_new(kdf) : NULL;
    ok = ctx != NULL && EVP_KDF_derive(ctx, key, 32, params) == 1;
    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    return ok;
}

typedef struct {
    OSSL_LIB_CTX *libctx;
    unsigned char *password;
    size_t password_len;
    unsigned char *salt;
    size_t salt_len;
    size_t iter;
    int password_set;
    int salt_set;
} bee2_belt_pbkdf_ctx_t;

static void belt_pbkdf_clear(bee2_belt_pbkdf_ctx_t *ctx) {
    if (!ctx)
        return;
    OPENSSL_clear_free(ctx->password, ctx->password_len);
    OPENSSL_clear_free(ctx->salt, ctx->salt_len);
    ctx->password = ctx->salt = NULL;
    ctx->password_len = ctx->salt_len = 0;
    ctx->iter = 0;
    ctx->password_set = 0;
    ctx->salt_set = 0;
}

static void *belt_pbkdf_newctx(void *provctx) {
    bee2_belt_pbkdf_ctx_t *ctx = OPENSSL_zalloc(sizeof(*ctx));
    if (ctx != NULL)
        ctx->libctx = bee2_provider_libctx(provctx);
    return ctx;
}

static void belt_pbkdf_freectx(void *vctx) {
    bee2_belt_pbkdf_ctx_t *ctx = vctx;
    belt_pbkdf_clear(ctx);
    OPENSSL_free(ctx);
}

static void belt_pbkdf_reset(void *vctx) {
    belt_pbkdf_clear(vctx);
}

static int belt_pbkdf_set_ctx_params(void *vctx, const OSSL_PARAM params[]) {
    bee2_belt_pbkdf_ctx_t *ctx = vctx;
    const OSSL_PARAM *pwd, *salt, *iter_param;
    const void *pwd_data = NULL, *salt_data = NULL;
    unsigned char *new_pwd = NULL, *new_salt = NULL;
    size_t pwd_len = 0, salt_len = 0;
    uint64_t iter;

    if (!params)
        return 1;
    pwd = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_PASSWORD);
    salt = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_SALT);
    iter_param = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_ITER);
    iter = ctx->iter;
    if (iter_param && (!OSSL_PARAM_get_uint64(iter_param, &iter) ||
                       iter == 0 || iter > SIZE_MAX))
        return 0;
    if ((pwd && (!OSSL_PARAM_get_octet_string_ptr(pwd, &pwd_data, &pwd_len) ||
                 (pwd_len != 0 && pwd_data == NULL))) ||
        (salt && (!OSSL_PARAM_get_octet_string_ptr(salt, &salt_data, &salt_len) ||
                  (salt_len != 0 && salt_data == NULL))))
        return 0;
    if (pwd_len != 0 && (new_pwd = OPENSSL_memdup(pwd_data, pwd_len)) == NULL)
        return 0;
    if (salt_len != 0 && (new_salt = OPENSSL_memdup(salt_data, salt_len)) == NULL) {
        OPENSSL_clear_free(new_pwd, pwd_len);
        return 0;
    }
    if (pwd) {
        OPENSSL_clear_free(ctx->password, ctx->password_len);
        ctx->password = new_pwd;
        ctx->password_len = pwd_len;
        ctx->password_set = 1;
    }
    if (salt) {
        OPENSSL_clear_free(ctx->salt, ctx->salt_len);
        ctx->salt = new_salt;
        ctx->salt_len = salt_len;
        ctx->salt_set = 1;
    }
    ctx->iter = (size_t)iter;
    return 1;
}

static int
belt_pbkdf_derive(void *vctx, unsigned char *key, size_t keylen, const OSSL_PARAM params[]) {
    bee2_belt_pbkdf_ctx_t *ctx = vctx;
    if (key == NULL || keylen != 32 || !belt_pbkdf_set_ctx_params(ctx, params) ||
        !ctx->password_set || !ctx->salt_set || ctx->iter == 0)
        return 0;
    return bee2_pbkdf2(ctx->libctx, key, ctx->password, ctx->password_len,
                       ctx->salt, ctx->salt_len, ctx->iter);
}

static const OSSL_PARAM *belt_pbkdf_gettable_params(void *provctx) {
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_size_t(OSSL_KDF_PARAM_SIZE, NULL), OSSL_PARAM_END
    };
    (void)provctx;
    return params;
}

static int belt_pbkdf_get_params(OSSL_PARAM params[]) {
    OSSL_PARAM *size = OSSL_PARAM_locate(params, OSSL_KDF_PARAM_SIZE);
    return size == NULL || OSSL_PARAM_set_size_t(size, 32);
}

static const OSSL_PARAM belt_pbkdf_settable[] = {
    OSSL_PARAM_octet_string(OSSL_KDF_PARAM_PASSWORD, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SALT, NULL, 0),
    OSSL_PARAM_uint64(OSSL_KDF_PARAM_ITER, NULL),
    OSSL_PARAM_END};

static const OSSL_PARAM *belt_pbkdf_settable_ctx_params(void *ctx, void *provctx) {
    (void)ctx;
    (void)provctx;
    return belt_pbkdf_settable;
}

const OSSL_DISPATCH bee2_belt_pbkdf_functions[] = {
    {OSSL_FUNC_KDF_GETTABLE_PARAMS, (void (*)(void))belt_pbkdf_gettable_params},
    {OSSL_FUNC_KDF_GET_PARAMS, (void (*)(void))belt_pbkdf_get_params},
    {OSSL_FUNC_KDF_NEWCTX, (void (*)(void))belt_pbkdf_newctx},
    {OSSL_FUNC_KDF_FREECTX, (void (*)(void))belt_pbkdf_freectx},
    {OSSL_FUNC_KDF_RESET, (void (*)(void))belt_pbkdf_reset},
    {OSSL_FUNC_KDF_DERIVE, (void (*)(void))belt_pbkdf_derive},
    {OSSL_FUNC_KDF_SET_CTX_PARAMS, (void (*)(void))belt_pbkdf_set_ctx_params},
    {OSSL_FUNC_KDF_SETTABLE_CTX_PARAMS, (void (*)(void))belt_pbkdf_settable_ctx_params},
    {0, NULL}};
