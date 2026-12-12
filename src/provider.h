#ifndef BEE2_PROVIDER_H
#define BEE2_PROVIDER_H

#include <openssl/crypto.h>
#include <openssl/core.h>

/* Each provider instance owns a child library context.  It borrows the
 * parent's provider configuration without using the process-global ctx. */
typedef struct {
    OSSL_LIB_CTX *libctx;
} bee2_provider_ctx_t;

static inline OSSL_LIB_CTX *bee2_provider_libctx(const void *provctx) {
    const bee2_provider_ctx_t *ctx = provctx;
    return ctx != NULL ? ctx->libctx : NULL;
}

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#define BEE2_PROVIDER_EXPORT __declspec(dllexport)
#elif defined(__GNUC__) || defined(__clang__)
#define BEE2_PROVIDER_EXPORT __attribute__((visibility("default")))
#else
#define BEE2_PROVIDER_EXPORT
#endif

/* ---- Cipher dispatch tables --------------------------------------- */

/* BELT block cipher modes (STB 34.101.31) */
extern const OSSL_DISPATCH bee2_belt_128_ecb_functions[];
extern const OSSL_DISPATCH bee2_belt_192_ecb_functions[];
extern const OSSL_DISPATCH bee2_belt_256_ecb_functions[];
extern const OSSL_DISPATCH bee2_belt_128_cbc_functions[];
extern const OSSL_DISPATCH bee2_belt_192_cbc_functions[];
extern const OSSL_DISPATCH bee2_belt_256_cbc_functions[];
extern const OSSL_DISPATCH bee2_belt_128_cfb_functions[];
extern const OSSL_DISPATCH bee2_belt_192_cfb_functions[];
extern const OSSL_DISPATCH bee2_belt_256_cfb_functions[];
extern const OSSL_DISPATCH bee2_belt_128_ctr_functions[];
extern const OSSL_DISPATCH bee2_belt_192_ctr_functions[];
extern const OSSL_DISPATCH bee2_belt_256_ctr_functions[];
extern const OSSL_DISPATCH bee2_belt_128_bde_functions[];
extern const OSSL_DISPATCH bee2_belt_192_bde_functions[];
extern const OSSL_DISPATCH bee2_belt_256_bde_functions[];

/* BELT disk encryption (STB 34.101.31) */
extern const OSSL_DISPATCH bee2_belt_128_sde_functions[];
extern const OSSL_DISPATCH bee2_belt_192_sde_functions[];
extern const OSSL_DISPATCH bee2_belt_256_sde_functions[];

/* BELT AEAD modes (STB 34.101.31) */
extern const OSSL_DISPATCH bee2_belt_128_che_functions[];
extern const OSSL_DISPATCH bee2_belt_192_che_functions[];
extern const OSSL_DISPATCH bee2_belt_256_che_functions[];
extern const OSSL_DISPATCH bee2_belt_128_dwp_functions[];
extern const OSSL_DISPATCH bee2_belt_192_dwp_functions[];
extern const OSSL_DISPATCH bee2_belt_256_dwp_functions[];

/* BELT-KWP key wrapping (STB 34.101.31) */
extern const OSSL_DISPATCH bee2_belt_kwp128_functions[];
extern const OSSL_DISPATCH bee2_belt_kwp192_functions[];
extern const OSSL_DISPATCH bee2_belt_kwp256_functions[];

/* BASH-PRGAE AEAD variants (STB 34.101.77) */
extern const OSSL_DISPATCH bee2_bash_prgae_1281_functions[];
extern const OSSL_DISPATCH bee2_bash_prgae_1282_functions[];
extern const OSSL_DISPATCH bee2_bash_prgae_1921_functions[];
extern const OSSL_DISPATCH bee2_bash_prgae_1922_functions[];
extern const OSSL_DISPATCH bee2_bash_prgae_2561_functions[];
extern const OSSL_DISPATCH bee2_bash_prgae_2562_functions[];

/* ---- Digest dispatch tables --------------------------------------- */

/* BELT-Hash (STB 34.101.31) */
extern const OSSL_DISPATCH bee2_belt_hash_functions[];

/* BASH sponge hash — named by OUTPUT size (STB 34.101.77)
 *   bee2_bash256_functions  ←  bash_hash128, security l=128, 32-byte output
 *   bee2_bash384_functions  ←  bash_hash192, security l=192, 48-byte output
 *   bee2_bash512_functions  ←  bash_hash256, security l=256, 64-byte output  */
extern const OSSL_DISPATCH bee2_bash256_functions[];
extern const OSSL_DISPATCH bee2_bash384_functions[];
extern const OSSL_DISPATCH bee2_bash512_functions[];

/* ---- MAC dispatch tables ------------------------------------------ */

/* HMAC over STB digests */
extern const OSSL_DISPATCH bee2_hmac_functions[];

/* BELT-MAC (STB 34.101.31) */
extern const OSSL_DISPATCH bee2_belt_mac128_functions[];
extern const OSSL_DISPATCH bee2_belt_mac192_functions[];
extern const OSSL_DISPATCH bee2_belt_mac256_functions[];

/* ---- KDF dispatch tables ------------------------------------------ */

int bee2_pbkdf2(OSSL_LIB_CTX *libctx, unsigned char key[32],
                const unsigned char *password, size_t password_len,
                const unsigned char *salt, size_t salt_len, size_t iterations);
extern const OSSL_DISPATCH bee2_belt_pbkdf_functions[];

/* ---- RAND dispatch tables ----------------------------------------- */

/* BRNG (STB 34.101.47) */
extern const OSSL_DISPATCH bee2_brng_ctr_hbelt_functions[];
extern const OSSL_DISPATCH bee2_brng_hmac_hbelt_functions[];

/* ---- KEYMGMT dispatch tables -------------------------------------- */

/* BIGN key management (STB 34.101.45) */
extern const OSSL_DISPATCH bee2_bign_256_keymgmt_functions[];
extern const OSSL_DISPATCH bee2_bign_384_keymgmt_functions[];
extern const OSSL_DISPATCH bee2_bign_512_keymgmt_functions[];
extern const OSSL_DISPATCH bee2_bign_keymgmt_functions[];

/* ---- KEYEXCH dispatch tables ------------------------------------- */

/* BIGN Diffie--Hellman and optional BAKE-KDF (STB 34.101.45/66) */
extern const OSSL_DISPATCH bee2_bign_keyexchange_functions[];

/* ---- SIGNATURE dispatch tables ------------------------------------ */

/* BIGN signature (STB 34.101.45) */
extern const OSSL_DISPATCH bee2_bign_256_signature_functions[];
extern const OSSL_DISPATCH bee2_bign_384_signature_functions[];
extern const OSSL_DISPATCH bee2_bign_512_signature_functions[];
extern const OSSL_DISPATCH bee2_bign_generic_signature_functions[];
extern const OSSL_DISPATCH bee2_bign_hspec_signature_functions[];
extern const OSSL_DISPATCH bee2_bign_256_hbelt_signature_functions[];
extern const OSSL_DISPATCH bee2_bign_256_bash256_signature_functions[];
extern const OSSL_DISPATCH bee2_bign_384_bash384_signature_functions[];
extern const OSSL_DISPATCH bee2_bign_512_bash512_signature_functions[];

/* ---- Asymmetric cipher dispatch tables ---------------------------- */

extern const OSSL_DISPATCH bee2_bign_keytransport_functions[];

/* ---- ENCODER/DECODER dispatch tables ----------------------------- */

#define BEE2_DECLARE_BIGN_ENCODERS(GROUP) \
    extern const OSSL_DISPATCH bee2_bign_##GROUP##_private_pem_encoder_functions[]; \
    extern const OSSL_DISPATCH bee2_bign_##GROUP##_private_der_encoder_functions[]; \
    extern const OSSL_DISPATCH bee2_bign_##GROUP##_public_pem_encoder_functions[]; \
    extern const OSSL_DISPATCH bee2_bign_##GROUP##_public_der_encoder_functions[]

BEE2_DECLARE_BIGN_ENCODERS(any);
BEE2_DECLARE_BIGN_ENCODERS(256);
BEE2_DECLARE_BIGN_ENCODERS(384);
BEE2_DECLARE_BIGN_ENCODERS(512);
#undef BEE2_DECLARE_BIGN_ENCODERS

extern const OSSL_DISPATCH bee2_bign_pkcs8_decoder_functions[];
extern const OSSL_DISPATCH bee2_stb_epki_decoder_functions[];
extern const OSSL_DISPATCH bee2_stb_pem_decoder_functions[];
extern const OSSL_DISPATCH bee2_bign_spki_decoder_functions[];

#endif /* BEE2_PROVIDER_H */
