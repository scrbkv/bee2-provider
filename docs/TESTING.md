# Testing Bee2 Provider

## Build and run

```sh
git clone --recurse-submodules https://github.com/scrbkv/bee2-provider.git
cd bee2-provider
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
    -DBEE2_PROVIDER_BUILD_TESTS=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

To test against another OpenSSL installation, configure a fresh build tree
with `-DOPENSSL_ROOT_DIR=/path/to/openssl`. CMake looks for the CLI under
that prefix before falling back to the system search path. To select the
CLI explicitly, pass `-DBEE2_OPENSSL_EXECUTABLE=/path/to/openssl/bin/openssl`.
Use the CLI and runtime `libcrypto` from the same installation, and set
the loader search path if needed.

Run the regression or STB groups separately:

```sh
ctest --test-dir build -L regression --output-on-failure
ctest --test-dir build -L stb --output-on-failure
```

[STB test vectors](STB_COVERAGE.md) lists the published answers used by the
suite. Round trips and comparisons with Bee2 or bee2evp check interoperability;
they do not replace independent known answers.

## `bee2evp` interoperability

Use a dedicated OpenSSL installation with a functioning `bee2evp` engine:

```sh
cmake -S . -B build-interop -DBEE2_PROVIDER_BUILD_TESTS=ON \
    -DBEE2_PROVIDER_ENABLE_INTEROP=ON \
    -DBEE2_INTEROP_PROVIDER_OPENSSL=/opt/openssl/bin/openssl \
    -DBEE2_INTEROP_BEE2EVP_OPENSSL=/opt/bee2evp/bin/openssl \
    -DBEE2_INTEROP_BEE2EVP_LD_LIBRARY_PATH=/opt/bee2evp/lib \
    -DBEE2_INTEROP_BEE2EVP_OPENSSL_CONF=/opt/bee2evp/openssl.cnf \
    -DBEE2_INTEROP_LEGACY_TOOL=/opt/bee2evp/bin/bee2evp-cipher-tool
cmake --build build-interop --parallel
ctest --test-dir build-interop -L interop --output-on-failure
```

Build the legacy helper from `tests/interop_cipher_tool.c` using the pinned
OpenSSL 1.1.1 headers and libcrypto, as in the CI job. The engine is not
loaded into the modern OpenSSL process.

The interop suite exchanges AES-PBES2 encrypted BIGN keys and verifies
signatures in both directions. The BELT-256 modes also cross-decrypt
file-sized inputs using 4 KiB CLI buffers. Provider Annex E and the
legacy engine's `-belt-kwp256` file format are not interchangeable; see
[Usage](USAGE.md). The separate historical-key test checks the provider's
own upgrade path against frozen PEM/DER fixture bytes and historical SPKIs. It
also loads the published Annex E.5 ciphertext as an independent PKCS#8 fixture
and compares its public key against Annex G.1. The certificate matrix checks
mixed engine/provider trust chains against the intended and an unrelated root.

Runtime packaging CI extracts the produced TGZ and checks config-only module
loading, a PBKDF vector and signing with a password-encrypted BIGN key.

The matrix covers supported BELT modes, AEAD, KWP, digests, MACs and BIGN
keys/signatures/certificates. Fixed, boundary and deterministic pseudorandom
inputs are checked in both directions where an engine implementation exists.

## Coverage and sanitizers

Configure GCC with `-DBEE2_PROVIDER_ENABLE_COVERAGE=ON` and run CTest.
Coverage reports help find untested behavior; there is no percentage target.
GitHub Actions also runs the native tests under ASan/UBSan and a short
ASN.1 fuzz run. See [CI](CI.md) for the build matrix.

The BIGN tests verify encrypted PEM and DER via the provider API and OpenSSL
STORE. The CLI tests generate encrypted PEM and extract its existing DER
envelope for the STORE test; they do not assume that `genpkey` encrypts DER.
