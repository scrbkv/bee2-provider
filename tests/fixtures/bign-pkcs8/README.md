# Synthetic previous-version keys

These keys are public test-only material. Never use them outside the test
suite. The password for all fixtures is `bee2-test-fixture`.

The module used to generate them was Release-built against OpenSSL 3.5.10
from provider tree `458605548c6c4f31e35bfc7e5b3ace933f8244bb` (the exact
tree of pre-PBKDF2-change main commit `7331c8a11ab77d9d12f7a26ead897f1ee2754c4a`),
with Bee2 `4341f7a5c300f8e6dc292559e671eb899d831433`. For each curve and
cipher, generation and public-key export used that module:

```sh
openssl genpkey -provider default -provider bee2_provider \
  -algorithm "bign-$bits" "-$cipher" -pass pass:bee2-test-fixture -out "$name.pem"
openssl pkey -provider default -provider bee2_provider \
  -in "$name.pem" -passin pass:bee2-test-fixture -pubout -out "$name.spki.pem"
```

BELT-KWP selects STB Annex E; AES-256-CBC selects standard PBES2.
DER input in the test is the identical encrypted payload removed from the
original PEM envelope, not a key re-encoded by a newer provider.
Do not regenerate these fixtures while changing the implementation.

## Published Annex E.5 example

`annex-e5.pem` is a DER EncryptedPrivateKeyInfo in a PEM envelope, assembled
without the provider from the corrected E.5 salt, password, iteration count
and protected scalar in [the published BIGN specification][e5]. The golden
`annex-e5.spki.pem` embeds the public point Q published in the corresponding
[Annex G.1 table][g1], not one produced by the module under test. The changed
file flips only the last bit of the last ciphertext octet. The test password
is the published ASCII string `B194BAC80A08F53B`; this key is not secret.

[e5]: https://github.com/bcrypto/bign/blob/fb27a988de2c00561cd2488d7f9f12f683ff0e99/spec/96Password.tex#L203-L234
[g1]: https://github.com/bcrypto/bign/blob/fb27a988de2c00561cd2488d7f9f12f683ff0e99/spec/94Test.tex#L9-L25
