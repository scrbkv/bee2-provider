/* Keep these public identifiers independent of src/bee2_oids.h.
 * BELT: STB 34.101.31 Annex B; HMAC/BRNG: STB 34.101.47 Annex A;
 * BASH: STB 34.101.77 algorithm identifiers; BIGN: STB 34.101.45 Annex A.
 */
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <stdio.h>

#define OID(stb, suffix) "1.2.112.0.2.0.34.101." #stb "." #suffix
#define CHECK(type, name, oid) do { \
    EVP_##type *algorithm = EVP_##type##_fetch(NULL, oid, "provider=bee2"); \
    if (algorithm == NULL || !EVP_##type##_is_a(algorithm, name)) { \
        fprintf(stderr, "OID %s does not resolve to %s (%s)\n", oid, name, #type); \
        ok = 0; \
    } \
    EVP_##type##_free(algorithm); \
} while (0)
#define BELT_CIPHERS(mode, a, b, c) \
    CHECK(CIPHER, "belt-" #mode "128", OID(31, a)); \
    CHECK(CIPHER, "belt-" #mode "192", OID(31, b)); \
    CHECK(CIPHER, "belt-" #mode "256", OID(31, c))

int main(int argc, char **argv)
{
    OSSL_PROVIDER *provider;
    int ok = 1;

    if (argc != 2 || !OSSL_PROVIDER_set_default_search_path(NULL, argv[1]))
        return 2;
    provider = OSSL_PROVIDER_load(NULL, "bee2_provider");
    if (provider == NULL)
        return 2;

    BELT_CIPHERS(ecb, 11, 12, 13);
    BELT_CIPHERS(cbc, 21, 22, 23);
    BELT_CIPHERS(cfb, 31, 32, 33);
    BELT_CIPHERS(ctr, 41, 42, 43);
    BELT_CIPHERS(dwp, 61, 62, 63);
    BELT_CIPHERS(che, 64, 65, 66);
    BELT_CIPHERS(kwp, 71, 72, 73);
    BELT_CIPHERS(bde, 111, 112, 113);
    BELT_CIPHERS(sde, 121, 122, 123);

    CHECK(CIPHER, "bash-prg-ae1281", OID(77, 31));
    CHECK(CIPHER, "bash-prg-ae1282", OID(77, 32));
    CHECK(CIPHER, "bash-prg-ae1921", OID(77, 33));
    CHECK(CIPHER, "bash-prg-ae1922", OID(77, 34));
    CHECK(CIPHER, "bash-prg-ae2561", OID(77, 35));
    CHECK(CIPHER, "bash-prg-ae2562", OID(77, 36));

    CHECK(MD, "belt-hash", OID(31, 81));
    CHECK(MD, "bash256", OID(77, 11));
    CHECK(MD, "bash384", OID(77, 12));
    CHECK(MD, "bash512", OID(77, 13));

    CHECK(MAC, "belt-mac128", OID(31, 51));
    CHECK(MAC, "belt-mac192", OID(31, 52));
    CHECK(MAC, "belt-mac256", OID(31, 53));
    CHECK(MAC, "belt-hmac", OID(47, 12));
    CHECK(RAND, "brng-ctr-hbelt", OID(47, 22));
    CHECK(RAND, "brng-hmac-hbelt", OID(47, 32));

    CHECK(KEYMGMT, "bign-pubkey", OID(45, 2.1));
    CHECK(KEYMGMT, "bign-256", OID(45, 3.1));
    CHECK(KEYMGMT, "bign-384", OID(45, 3.2));
    CHECK(KEYMGMT, "bign-512", OID(45, 3.3));

    CHECK(SIGNATURE, "bign-with-hspec", OID(45, 11));
    CHECK(SIGNATURE, "bign-with-hbelt", OID(45, 12));
    CHECK(SIGNATURE, "bign-with-bash256", OID(45, 13));
    CHECK(SIGNATURE, "bign-with-bash384", OID(45, 14));
    CHECK(SIGNATURE, "bign-with-bash512", OID(45, 15));

    CHECK(ASYM_CIPHER, "bign-keytransport", OID(45, 41));

    OSSL_PROVIDER_unload(provider);
    return ok ? 0 : 1;
}
