#!/usr/bin/env bash
# Exercise the published TGZ, never the build-tree module.
set -euo pipefail
[[ $# == 2 ]] || { echo "Usage: $0 OPENSSL RUNTIME_TGZ" >&2; exit 2; }
openssl=$(realpath "$1")
archive=$(realpath "$2")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
umask 077
mkdir "$work/home" "$work/install"
tar -xzf "$archive" -C "$work/install"
mapfile -t modules < <(find "$work/install" -type f -name bee2_provider.so)
[[ ${#modules[@]} == 1 ]]
cd "$work"
cat > openssl.cnf <<EOF
openssl_conf = openssl_init
config_diagnostics = 1

[openssl_init]
providers = provider_section
[provider_section]
default = default_section
bee2_provider = bee2_section
[default_section]
activate = 1
[bee2_section]
module = "${modules[0]}"
activate = 1
EOF
unset OPENSSL_MODULES OPENSSL_CONF_INCLUDE
export HOME="$work/home" OPENSSL_CONF="$work/openssl.cnf" LC_ALL=C
export BEE2_SMOKE_PASSWORD=ci-fixture-only

"$openssl" list -providers | grep -Fx '  bee2_provider'
actual=$("$openssl" kdf -keylen 32 -kdfopt pass:password -kdfopt salt:salt -kdfopt iter:2 BELT-PBKDF)
[[ $actual == 47:19:CA:62:21:C8:C5:B8:65:B7:37:31:DE:11:4E:54:F5:CE:E1:AD:BC:07:D4:CC:56:7F:2F:89:FE:23:41:DA ]]
"$openssl" genpkey -algorithm bign-256 -belt-kwp256 -pass env:BEE2_SMOKE_PASSWORD -out locked.pem
grep -Fx -- '-----BEGIN ENCRYPTED PRIVATE KEY-----' locked.pem
"$openssl" pkey -in locked.pem -passin env:BEE2_SMOKE_PASSWORD -pubout -out public.pem
printf '%s\n' 'Bee2 install smoke' > message.txt
"$openssl" dgst -belt-hash -sign locked.pem -passin env:BEE2_SMOKE_PASSWORD -out signature.bin message.txt
"$openssl" dgst -belt-hash -verify public.pem -signature signature.bin message.txt
if "$openssl" pkey -in locked.pem -passin pass:wrong-ci-password -pubout > /dev/null 2>&1; then
    echo 'Wrong password unexpectedly accepted' >&2
    exit 1
fi
echo 'Packaged provider: config load, known KDF, encrypted BIGN sign/verify and wrong-password check passed'
