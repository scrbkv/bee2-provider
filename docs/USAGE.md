# Using Bee2 Provider

## BIGN keys

BIGN private keys use PKCS#8 `PrivateKeyInfo` and
`EncryptedPrivateKeyInfo`; public keys use `SubjectPublicKeyInfo`. Both DER
and PEM work with OpenSSL's `file:` STORE loader.

The decoder accepts the three standard BIGN curves, by name or as
explicit parameters. Inherited parameters are not supported. The input
limits are 2 MiB for PEM text and 1 MiB for DER.

Select a cipher explicitly to encrypt. `OSSL_ENCODER_CTX_set_cipher()`
accepts `"default"` or `"belt-kwp256"` for STB 34.101.45 Annex E:
PBKDF2-HMAC-HBELT derives a 32-byte key, and BELT-KWP-256 wraps the raw
private scalar with a zero header. The decoder recovers the named curve
from the scalar length; explicit-parameter encoding is not preserved.
Selecting a supported conventional CBC cipher (for example
`AES-256-CBC`) instead uses OpenSSL's ordinary PBES2 over PKCS#8.

For migration to or from the bee2evp engine on OpenSSL 1.1.1, use ordinary
AES-256-CBC PBES2. The pinned engine's legacy CLI protects the whole PKCS#8
object when passed `-belt-kwp256`; this provider's identically named option
wraps the private scalar per Annex E. Those two encrypted containers are
not interchangeable. Re-encrypt with AES-256-CBC in the toolchain that can
open the existing key before moving it to the other toolchain.
When the OpenSSL default provider is loaded, BELT-PBKDF and STB PBES2
use OpenSSL PBKDF2 with Bee2's belt-hash. Without the default provider
they use Bee2's PBKDF2 and produce the same derived key.

Generate and encrypt a BIGN key using stock OpenSSL (load the `default` and
`bee2_provider` providers; set `OPENSSL_MODULES` or use `-provider-path`):

```sh
openssl genpkey -provider default -provider bee2_provider \
    -algorithm bign-256 -belt-kwp256 -pass env:BIGN_PASSWORD -out key.pem
openssl pkey -provider default -provider bee2_provider \
    -in key.pem -passin env:BIGN_PASSWORD -pubout -out key.pub.pem
```

For an existing unencrypted key, use `openssl pkey -in plain.pem
-belt-kwp256 -passout env:BIGN_PASSWORD -out key.pem` with the providers
loaded. A password without an explicitly selected cipher does not enable
encryption in stock OpenSSL.

**With OpenSSL 3.5, use PEM for encrypted private-key output from the CLI.**
In [OpenSSL 3.5.10's `genpkey`](https://github.com/openssl/openssl/blob/openssl-3.5.10/apps/genpkey.c#L263-L283),
the PEM writer receives the selected cipher and passphrase. The
`-outform DER` branch calls `i2d_PrivateKey_bio()` without either,
so the command can succeed and write an unencrypted `PrivateKeyInfo`
even when encryption was requested. This is a CLI limitation, not a
limitation of DER or of the Bee2 Provider encoder.
`openssl pkey` in 3.5 rejects a cipher with DER output.

For encrypted DER, use `OSSL_ENCODER` with DER output and set both the
cipher and passphrase explicitly. Alternatively, extract the DER payload
from a verified `ENCRYPTED PRIVATE KEY` PEM file without decoding the
private key. Check that the output is `EncryptedPrivateKeyInfo`; a
successful command or a `.der` suffix does not prove encryption.
[OpenSSL 4.1.0's `genpkey`](https://github.com/openssl/openssl/blob/openssl-4.1.0/apps/genpkey.c#L264-L275)
passes the cipher and passphrase to its encoder for both PEM and DER.

OpenSSL 4.0 and later accept provider encoder options from the command line:

```sh
openssl genpkey -provider default -provider bee2_provider \
    -algorithm bign-256 -belt-kwp256 -pass env:BIGN_PASSWORD \
    -encopt stb-pbkdf2-iterations:12000 -encopt stb-pbkdf2-saltlen:24 \
    -out key.pem
```

The same options work with `openssl pkey`. On OpenSSL 3.x, configure them
through `OSSL_ENCODER_CTX_set_params()`.

`openssl pkcs8 -topk8` cannot produce the Annex E encrypted BIGN scalar:
its `-v2`, `-v2prf`, `-iter` and `-saltlen` act on the **whole PKCS#8 DER
key** through OpenSSL's generic PBES2 implementation, not on the raw
BIGN scalar. Selecting STB algorithm identifiers does not change that
input format. Use `genpkey` or `pkey` with `-belt-kwp256` instead.

Annex E defaults to 10,000 iterations and a random 16-byte salt.
The encoder parameters are `stb-pbkdf2-iterations` (unsigned int, 1
through INT_MAX) and `stb-pbkdf2-saltlen` (size_t). The salt may be empty,
but STB recommends at least 8 bytes and 10,000 iterations. The resulting
container must fit the 1 MiB DER limit. The decoder defaults to a
1,000,000-iteration cap; set `stb-pbkdf2-max-decode-iterations` to override
it. This cap does not apply to ordinary OpenSSL PBES2.

## BIGN signatures in certificates and requests

OpenSSL 4.1 and later can verify BIGN signatures with fixed HBELT and BASH
digest OIDs through its standard X.509 and CSR APIs. Earlier OpenSSL releases
can sign these objects and verify BIGN signatures through EVP with an
explicit digest. With `bign-with-hspec`, applications must read the digest
OID from the signature's `AlgorithmIdentifier` and pass the digest to EVP.
OpenSSL's generic ASN.1 verifier does not pass those parameters to providers.

## Cipher behavior

BELT-ECB and BELT-CBC use PKCS#7 padding by default. Disable padding with
`EVP_CIPHER_CTX_set_padding(ctx, 0)` for STB ciphertext stealing. With
nonaligned input, the final nonempty `EVP_CipherUpdate()` must include the
last complete 16-byte block and the partial block. Use EVP to control
that boundary; aligned input can be streamed normally.
With padding enabled, the output is PKCS#7 ciphertext rather than STB CTS.

BELT-CFB, BELT-CTR, BELT-DWP, BELT-CHE and BASH-PRG-AE accept non-block-aligned
data. BELT-BDE requires whole 16-byte blocks.

BELT-KWP and BELT-SDE each process one complete unit per operation:

- **KWP:** pass the entire key material to wrap (at least 16 bytes), or the
  entire wrapped object to unwrap (at least 32 bytes). Wrapping adds 16 bytes.
  The input length need not be a multiple of 16.
- **SDE:** pass one complete sector, at least 32 bytes and a multiple of 16.
  Reinitialize the operation with the next sector's IV before processing it.

Both modes support a one-shot cipher call and the ordinary EVP
`Init → Update → Final` sequence. In the latter, pass the whole unit in one
nonempty `Update`. A second nonempty `Update` is rejected; `Final` completes
the operation without writing more data.

`EVP_CIPHER_CTX_get_updated_iv()` reports CBC chaining state, while CFB and CTR
expose the current byte offset through `OSSL_CIPHER_PARAM_NUM`.

For one-shot BELT-DWP, BELT-CHE and BASH-PRG-AE calls, the provider
clears any bytes written by the call if authentication fails, including
when input and output share the same buffer. On the streaming EVP path,
decryption Update can return unauthenticated plaintext. Do not use or
publish that plaintext until Final has succeeded; discard it on failure.

## BIGN key agreement with BAKE-KDF

By default, BIGN key agreement returns the raw shared point. To derive
key bytes with BAKE-KDF instead, set the KDF type to `bake-kdf`:

```sh
umask 077
openssl pkeyutl -provider default -provider bee2_provider -derive \
    -inkey alice.pem -peerkey bob.pub.pem \
    -pkeyopt kdf-type:bake-kdf -pkeyopt kdf-outlen:32 -pkeyopt kdf-num:7 \
    -out shared.bin
```

Use keys on the same curve and agree on the KDF inputs at both ends.
The example uses no UKM. In EVP, pass `OSSL_EXCHANGE_PARAM_KDF_TYPE`
(`bake-kdf`), `OSSL_EXCHANGE_PARAM_KDF_OUTLEN` (`size_t`, 1–32 bytes,
default 32), `kdf-num` (unsigned 64-bit, default 0, at most `SIZE_MAX`), and optionally
`OSSL_EXCHANGE_PARAM_KDF_UKM` (octet string) to `EVP_PKEY_CTX_set_params()`.
The caller must authenticate the peer's public key and keep the derived
bytes secret.

## Key transport and random generators

BIGN key transport accepts a 16-byte provider-specific `header` octet-string
parameter through `EVP_PKEY_CTX_set_params()`. Its default is all zeroes.
BRNG instances require caller-provided key material; they do not automatically
collect entropy or independently offer prediction resistance.
