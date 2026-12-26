/* Real BIGN ASN.1 seeds generated through public OpenSSL encoders. */
#include <openssl/core_names.h>
#include <openssl/decoder.h>
#include <openssl/encoder.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/crypto.h>
#include <stdio.h>
#include <string.h>

static int same_octets(const EVP_PKEY *expected, const EVP_PKEY *decoded,
                       const char *param)
{
    unsigned char a[128], b[128]; /* A BIGN-512 public key is 128 bytes. */
    size_t alen = 0, blen = 0;
    int ok;

    ok = EVP_PKEY_get_octet_string_param(expected, param, a, sizeof(a), &alen) &&
         EVP_PKEY_get_octet_string_param(decoded, param, b, sizeof(b), &blen) &&
         alen != 0 && alen == blen && CRYPTO_memcmp(a, b, alen) == 0;
    OPENSSL_cleanse(a, sizeof(a));
    OPENSSL_cleanse(b, sizeof(b));
    return ok;
}

static int check_der(EVP_PKEY *expected, const unsigned char *data,
                     size_t len, const char *structure, int selection,
                     const char *encoding)
{
    EVP_PKEY *decoded = NULL;
    OSSL_DECODER_CTX *ctx = OSSL_DECODER_CTX_new_for_pkey(
        &decoded, "DER", structure, "bign", selection, NULL, "provider=bee2");
    char actual_encoding[32];
    int ok;

    ok = ctx && OSSL_DECODER_from_data(ctx, &data, &len) && len == 0 &&
         decoded && same_octets(expected, decoded, OSSL_PKEY_PARAM_PUB_KEY) &&
         EVP_PKEY_get_utf8_string_param(decoded, OSSL_PKEY_PARAM_EC_ENCODING,
                                        actual_encoding, sizeof(actual_encoding), NULL) &&
         strcmp(actual_encoding, encoding) == 0;
    if (ok && selection == EVP_PKEY_KEYPAIR)
        ok = same_octets(expected, decoded, OSSL_PKEY_PARAM_PRIV_KEY);
    OSSL_DECODER_CTX_free(ctx);
    EVP_PKEY_free(decoded);
    return ok;
}

static int save(EVP_PKEY *key, const char *dir, const char *filename,
                unsigned char selector, const char *format,
                const char *structure, int selection, int encrypted,
                const char *encoding)
{
    static const unsigned char password[] = "fuzz-password";
    unsigned int iterations = 2;
    OSSL_PARAM params[] = {
        OSSL_PARAM_uint("stb-pbkdf2-iterations", &iterations),
        OSSL_PARAM_END
    };
    OSSL_ENCODER_CTX *ctx = NULL;
    unsigned char *out = NULL;
    size_t len = 0;
    FILE *f = NULL;
    char path[1024];
    int ok = 0;

    if (snprintf(path, sizeof(path), "%s/%s", dir, filename) >= (int)sizeof(path))
        goto end;
    ctx = OSSL_ENCODER_CTX_new_for_pkey(key, selection,
                                      format, structure, "provider=bee2");
    if (!ctx)
        goto end;
    if (encrypted && (!OSSL_ENCODER_CTX_set_cipher(ctx, "belt-kwp256", NULL) ||
                      !OSSL_ENCODER_CTX_set_params(ctx, params) ||
                      !OSSL_ENCODER_CTX_set_passphrase(ctx, password,
                                                       sizeof(password) - 1)))
        goto end;
    if (!OSSL_ENCODER_to_data(ctx, &out, &len) || !out || !len)
        goto end;
    if (encoding && !check_der(key, out, len, structure, selection, encoding))
        goto end;
    f = fopen(path, "wb");
    if (!f || fwrite(&selector, 1, 1, f) != 1 ||
        fwrite(out, 1, len, f) != len)
        goto end;
    ok = 1;
end:
    if (f && fclose(f) != 0)
        ok = 0;
    if (!ok) {
        fprintf(stderr, "Failed to prepare BIGN ASN.1 seed: %s\n", filename);
        ERR_print_errors_fp(stderr);
    }
    OPENSSL_clear_free(out, len);
    OSSL_ENCODER_CTX_free(ctx);
    return ok;
}

static EVP_PKEY *generate(const char *algorithm, char *encoding)
{
    OSSL_PARAM params[2];
    EVP_PKEY_CTX *gen = EVP_PKEY_CTX_new_from_name(NULL, algorithm, "provider=bee2");
    EVP_PKEY *key = NULL;

    if (encoding) {
        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_EC_ENCODING,
                                                    encoding, strlen(encoding) + 1);
        params[1] = OSSL_PARAM_construct_end();
    }
    if (!gen || EVP_PKEY_keygen_init(gen) <= 0 ||
        (encoding && EVP_PKEY_CTX_set_params(gen, params) <= 0) ||
        EVP_PKEY_keygen(gen, &key) <= 0) {
        EVP_PKEY_free(key);
        key = NULL;
        fprintf(stderr, "Failed to generate BIGN ASN.1 seed key: %s\n", algorithm);
        ERR_print_errors_fp(stderr);
    }
    EVP_PKEY_CTX_free(gen);
    return key;
}

static int save_der_pair(const char *dir, const char *algorithm, char *encoding)
{
    char private_file[64], public_file[64];
    EVP_PKEY *key;
    int ok;

    if (snprintf(private_file, sizeof(private_file), "%s-%s-private.der",
                 algorithm, encoding) >= (int)sizeof(private_file) ||
        snprintf(public_file, sizeof(public_file), "%s-%s-public.der",
                 algorithm, encoding) >= (int)sizeof(public_file))
        return 0;

    key = generate(algorithm, encoding);
    ok = key && save(key, dir, private_file, 0, "DER", "PrivateKeyInfo",
                     EVP_PKEY_KEYPAIR, 0, encoding) &&
                save(key, dir, public_file, 1, "DER", "SubjectPublicKeyInfo",
                     EVP_PKEY_PUBLIC_KEY, 0, encoding);
    EVP_PKEY_free(key);
    return ok;
}

int main(int argc, char **argv)
{
    OSSL_PROVIDER *def = NULL, *bee2 = NULL;
    char named[] = OSSL_PKEY_EC_ENCODING_GROUP;
    char explicit[] = OSSL_PKEY_EC_ENCODING_EXPLICIT;
    EVP_PKEY *key = NULL;
    int ok = 0;

    if (argc != 3 || !OSSL_PROVIDER_set_default_search_path(NULL, argv[1]))
        return 2;
    def = OSSL_PROVIDER_load(NULL, "default");
    bee2 = OSSL_PROVIDER_load(NULL, "bee2_provider");
    if (!def || !bee2)
        goto end;
    key = generate("bign-256", NULL);
    if (!key ||
        !save(key, argv[2], "private.der", 0, "DER", "PrivateKeyInfo",
              EVP_PKEY_KEYPAIR, 0, NULL) ||
        !save(key, argv[2], "public.der", 1, "DER", "SubjectPublicKeyInfo",
              EVP_PKEY_PUBLIC_KEY, 0, NULL) ||
        !save(key, argv[2], "encrypted.der", 2, "DER", "PrivateKeyInfo",
              EVP_PKEY_KEYPAIR, 1, NULL) ||
        !save(key, argv[2], "private.pem", 3, "PEM", "PrivateKeyInfo",
              EVP_PKEY_KEYPAIR, 0, NULL) ||
        !save_der_pair(argv[2], "bign-384", named) ||
        !save_der_pair(argv[2], "bign-384", explicit) ||
        !save_der_pair(argv[2], "bign-512", named) ||
        !save_der_pair(argv[2], "bign-512", explicit))
        goto end;
    ok = 1;
end:
    EVP_PKEY_free(key);
    OSSL_PROVIDER_unload(bee2);
    OSSL_PROVIDER_unload(def);
    if (!ok)
        fputs("Failed to create BIGN ASN.1 fuzz corpus\n", stderr);
    return ok ? 0 : 1;
}
