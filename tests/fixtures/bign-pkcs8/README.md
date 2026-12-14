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
