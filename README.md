# Bee2 Provider

Bee2 Provider makes Belarusian STB cryptographic algorithms from the
[Bee2 library](https://github.com/agievich/bee2) available through the
[OpenSSL 3 provider API](https://docs.openssl.org/3.0/man7/provider/).

## Algorithms

| Family | Interfaces |
| --- | --- |
| BELT | ECB, CBC, CFB, CTR, BDE, SDE; DWP, CHE; KWP-128/192/256; BELT-Hash; BELT-MAC-128/192/256; BELT-PBKDF |
| BASH | BASH-256/384/512; BASH-PRG-AE (128/192/256, profiles 1 and 2) |
| HMAC | HMAC with BELT-Hash and BASH-256/384/512 |
| BRNG | BRNG-CTR-HBELT, BRNG-HMAC-HBELT |
| BIGN | BIGN-256/384/512 key generation, signatures, key agreement, key transport, PKCS#8/SPKI DER and PEM |

BIGN supports named curve identifiers and explicit parameters. Signature
algorithms include BIGN with BELT-Hash, BASH digests and explicit hSpec digest
identifiers. With `bign-with-hspec`, select a digest of the appropriate length
and a registered digest OID; hSpec signature identifiers contain its OID as
an ASN.1 OBJECT parameter.

See [STB specifications and test vectors](docs/STB_COVERAGE.md) for OIDs
and the published examples covered by the tests.

## Requirements and build

- C11 compiler and CMake 3.20 or newer
- OpenSSL 3.0 or newer (headers, libcrypto and command-line utility)
- Git for the Bee2 submodule

```sh
git clone --recurse-submodules https://github.com/scrbkv/bee2-provider.git
cd bee2-provider
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
    -DBEE2_PROVIDER_BUILD_TESTS=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

With a separately installed OpenSSL, configure
`-DOPENSSL_ROOT_DIR=/path/to/openssl`. The runtime dynamic linker must load
`libcrypto` from the same OpenSSL installation used for building the provider.

## Installation and loading

```sh
cmake --install build --prefix /usr/local
```

By default the module is installed under `lib/ossl-modules` within the prefix.
Set `BEE2_PROVIDER_INSTALL_DIR` at CMake configuration time to choose another
relative module directory. The module suffix follows the platform.

For a session using the build-tree module:

```sh
OPENSSL_CONF=/dev/null OPENSSL_MODULES="$PWD/build" \
    openssl list -provider default -provider bee2_provider -providers
OPENSSL_CONF=/dev/null OPENSSL_MODULES="$PWD/build" \
    openssl list -provider default -provider bee2_provider -cipher-algorithms
```

For persistent loading, configure the provider in `openssl.cnf`:

```ini
openssl_conf = openssl_init

[openssl_init]
providers = provider_section

[provider_section]
default = default_section
bee2_provider = bee2_section

[default_section]
activate = 1

[bee2_section]
module = /usr/local/lib/ossl-modules/bee2_provider.so
activate = 1
```

Set `module` to the actual installed path. Load the `default` provider alongside
`bee2_provider` for standard ciphers, ASN.1 decoder chaining and `file:` STORE.

Use `openssl list -provider default -provider bee2_provider` with
`-digest-algorithms`, `-mac-algorithms`, `-kdf-algorithms`,
`-random-generators`, `-signature-algorithms` or `-key-managers` to inspect
other interfaces.

## Usage

See [usage notes](docs/USAGE.md) for BIGN key encryption and certificate
verification, BELT padding and CTS, and EVP parameters. In particular,
**use PEM for encrypted private-key output from the stock OpenSSL 3.5 CLI**;
use the encoder API for encrypted DER.

## Tests

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
    -DBEE2_PROVIDER_BUILD_TESTS=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

See [testing](docs/TESTING.md) for interop and coverage and [CI](docs/CI.md)
for the tested OpenSSL versions on Linux.

Security issues should be reported privately as described in
[Security Policy](SECURITY.md). The project is not FIPS validated.

## License

Apache License 2.0. See [LICENSE](LICENSE) and
[Third-party notices](THIRD_PARTY_NOTICES.md) for the Bee2 dependency.
