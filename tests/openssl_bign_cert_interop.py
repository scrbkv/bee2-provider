#!/usr/bin/env python3
"""BIGN key, CSR and certificate interoperability with bee2evp."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


SPEC_FIELDS = 10
DIGESTS = {
    "bign-256": "belt-hash",
    "bign-384": "bash384",
    "bign-512": "bash512",
}


def run_checked(cmd: list[str], env: dict[str, str] | None = None) -> bytes:
    result = subprocess.run(cmd, capture_output=True, env=env)
    if result.returncode:
        raise RuntimeError(
            f"Command failed ({result.returncode}): {' '.join(cmd)}\n"
            f"stdout:\n{result.stdout.decode(errors='replace')}\n"
            f"stderr:\n{result.stderr.decode(errors='replace')}"
        )
    return result.stdout


def resolve_executable(value: str, label: str) -> str:
    resolved = shutil.which(value) if Path(value).name == value else value
    if not resolved:
        raise RuntimeError(f"{label} OpenSSL executable not found: {value}")
    return resolved


def curve_bits(name: str) -> str:
    lowered = name.lower()
    for bits in ("256", "384", "512"):
        if bits in lowered:
            return bits
    raise RuntimeError(f"Unsupported BIGN algorithm: {name}")


def engine_env(ld_path: str, config: str) -> dict[str, str]:
    env = os.environ.copy()
    if ld_path != "-":
        current = env.get("LD_LIBRARY_PATH")
        env["LD_LIBRARY_PATH"] = f"{ld_path}:{current}" if current else ld_path
    if config != "-":
        env["OPENSSL_CONF"] = config
    return env


def check_mixed_chain(root: Path, toolchains, leaf_csr: Path, digest: str, days: int) -> None:
    config = root / "chain.cnf"
    config.write_text("""[req]
distinguished_name = dn
[dn]
commonName = Common Name
[root_ca]
basicConstraints = critical,CA:TRUE,pathlen:1
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[issuing_ca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
[leaf]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
subjectAltName = DNS:bee2.example.invalid
""", encoding="ascii")

    def call(tool, command, *args):
        _, cli, opts, env, _ = tool
        return run_checked([cli, command, *opts, *map(str, args)], env)

    anchors = {}
    csrs = {}
    for tool in toolchains:
        label, _, _, _, key = tool
        anchor = root / f"chain-{label}-root.pem"
        csr = root / f"chain-{label}-issuing.csr"
        call(tool, "req", "-new", "-x509", f"-{digest}", "-days", days,
             "-set_serial", 1, "-config", config, "-extensions", "root_ca",
             "-key", key, "-subj", f"/CN=Chain {label} root", "-out", anchor)
        call(tool, "req", "-new", f"-{digest}", "-config", config, "-key", key,
             "-subj", f"/CN=Chain {label} issuer", "-out", csr)
        anchors[label], csrs[label] = anchor, csr

    for signer, issuer in (toolchains, tuple(reversed(toolchains))):
        signer_label, _, _, _, signer_key = signer
        issuer_label, _, _, _, issuer_key = issuer
        anchor = anchors[signer_label]
        intermediate = root / f"chain-{signer_label}-intermediate.pem"
        leaf = root / f"chain-{signer_label}-leaf.pem"
        call(signer, "x509", "-req", f"-{digest}", "-days", days, "-set_serial", 2,
             "-in", csrs[issuer_label], "-CA", anchor, "-CAkey", signer_key,
             "-extfile", config, "-extensions", "issuing_ca", "-out", intermediate)
        call(issuer, "x509", "-req", f"-{digest}", "-days", days, "-set_serial", 3,
             "-in", leaf_csr, "-CA", intermediate, "-CAkey", issuer_key,
             "-extfile", config, "-extensions", "leaf", "-out", leaf)
        for label, cli, opts, env, _ in toolchains:
            verify = [cli, "verify", *opts, "-x509_strict", "-check_ss_sig",
                      "-purpose", "sslserver", "-verify_hostname", "bee2.example.invalid"]
            run_checked([*verify, "-trusted", str(anchor),
                         "-untrusted", str(intermediate), str(leaf)], env)
            wrong = subprocess.run(
                [*verify, "-trusted", str(anchors[issuer_label]),
                 "-untrusted", str(intermediate), str(leaf)], capture_output=True, env=env)
            if wrong.returncode <= 0 or b"error 20 at" not in wrong.stderr:
                raise RuntimeError(f"{label}: expected unfamiliar root to fail chain building; "
                                   f"got {wrong.returncode}: {wrong.stderr!r}")
            print(f"[OK] {label}: {signer_label} root → {issuer_label} issuer → leaf; wrong root rejected")


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: openssl_bign_cert_interop.py '<spec>'", file=sys.stderr)
        return 2
    parts = sys.argv[1].split("|")
    if len(parts) != SPEC_FIELDS:
        print(f"invalid spec: expected {SPEC_FIELDS} fields, got {len(parts)}", file=sys.stderr)
        return 2

    (provider_raw, bee2evp_raw, engine, ld_path, engine_conf,
     provider_path_raw, provider_alg_raw, bee2evp_alg, explicit_raw,
     days_raw) = parts
    provider_openssl = resolve_executable(provider_raw, "provider")
    bee2evp_openssl = resolve_executable(bee2evp_raw, "bee2evp")
    provider_bits = curve_bits(provider_alg_raw)
    bee2evp_bits = curve_bits(bee2evp_alg)
    if bee2evp_bits != provider_bits:
        raise RuntimeError("provider and bee2evp curves differ")
    provider_alg = f"bign-{provider_bits}"
    curve = f"bign-curve{bee2evp_bits}v1"
    digest = DIGESTS[provider_alg]
    days = int(days_raw)
    if days < 1:
        raise RuntimeError("days must be positive")

    provider_path = Path(provider_path_raw).resolve()
    provider_backend = [
        "-provider-path", str(provider_path), "-provider", "bee2_provider",
        "-provider", "default", "-provider", "base",
    ]
    bee2evp_backend = ["-engine", engine]
    bee2evp_env = engine_env(ld_path, engine_conf)
    check = subprocess.run(
        [bee2evp_openssl, "engine", "-t", "-c", engine],
        capture_output=True, text=True, env=bee2evp_env,
    )
    if check.returncode or "available" not in (check.stdout + check.stderr).lower():
        raise RuntimeError(f"bee2evp engine '{engine}' is unavailable")

    with tempfile.TemporaryDirectory(prefix="bee2_bee2evp_bign_") as temp:
        root = Path(temp)
        provider_key = root / "provider.key"
        bee2evp_params = root / "bee2evp.params"
        bee2evp_key = root / "bee2evp.key"
        provider_csr = root / "provider.csr"
        bee2evp_csr = root / "bee2evp.csr"
        provider_cert = root / "provider.crt"
        bee2evp_cert = root / "bee2evp.crt"

        run_checked([provider_openssl, "genpkey", *provider_backend,
                     "-algorithm", provider_alg, "-out", str(provider_key)])
        engine_params = [bee2evp_openssl, "genpkey", *bee2evp_backend,
                         "-genparam", "-algorithm", "bign",
                         "-pkeyopt", f"params:{curve}"]
        if explicit_raw == "1":
            engine_params += ["-pkeyopt", "enc_params:specified"]
        engine_params += ["-out", str(bee2evp_params)]
        run_checked(engine_params, bee2evp_env)
        run_checked([bee2evp_openssl, "genpkey", *bee2evp_backend,
                     "-paramfile", str(bee2evp_params),
                     "-out", str(bee2evp_key)], bee2evp_env)

        # Both OpenSSL implementations must read the other's private key.
        # Existing certificate tests only exchanged public key/certificate
        # material and did not verify this PKCS#8 interoperability.
        for key in (provider_key, bee2evp_key):
            for label, openssl, backend, env in (
                ("provider", provider_openssl, provider_backend, None),
                ("bee2evp", bee2evp_openssl, bee2evp_backend, bee2evp_env),
            ):
                exported = root / f"{key.stem}-{label}.pub"
                run_checked([openssl, "pkey", *backend, "-in", str(key),
                             "-pubout", "-out", str(exported)], env)
                if b"BEGIN PUBLIC KEY" not in exported.read_bytes():
                    raise RuntimeError(f"{label} failed to export public key from {key.name}")

        for openssl, backend, env, key, csr, subject in (
            (provider_openssl, provider_backend, None, provider_key, provider_csr,
             "/CN=bee2 provider"),
            (bee2evp_openssl, bee2evp_backend, bee2evp_env, bee2evp_key, bee2evp_csr,
             "/CN=bee2evp engine"),
        ):
            run_checked([openssl, "req", *backend, f"-{digest}", "-new",
                         "-key", str(key), "-subj", subject, "-out", str(csr)], env)

        for csr in (provider_csr, bee2evp_csr):
            run_checked([provider_openssl, "req", *provider_backend,
                         "-verify", "-in", str(csr)])
            run_checked([bee2evp_openssl, "req", *bee2evp_backend,
                         "-verify", "-in", str(csr)], bee2evp_env)

        for openssl, backend, env, key, cert, subject in (
            (provider_openssl, provider_backend, None, provider_key, provider_cert,
             "/CN=bee2 provider CA"),
            (bee2evp_openssl, bee2evp_backend, bee2evp_env, bee2evp_key, bee2evp_cert,
             "/CN=bee2evp engine CA"),
        ):
            run_checked([openssl, "req", *backend, f"-{digest}", "-new", "-x509",
                         "-key", str(key), "-subj", subject, "-days", str(days),
                         "-out", str(cert)], env)

        for cert in (provider_cert, bee2evp_cert):
            run_checked([provider_openssl, "x509", *provider_backend,
                         "-in", str(cert), "-noout", "-text"])
            run_checked([bee2evp_openssl, "x509", *bee2evp_backend,
                         "-in", str(cert), "-noout", "-text"], bee2evp_env)

        # -text parses X.509 without verifying signatures.
        for cert in (provider_cert, bee2evp_cert):
            for openssl, backend, env in (
                (provider_openssl, provider_backend, None),
                (bee2evp_openssl, bee2evp_backend, bee2evp_env),
            ):
                run_checked([openssl, "verify", *backend, "-check_ss_sig", "-CAfile", str(cert),
                             str(cert)], env)

        # Sign with both implementations using keys generated on both sides,
        # then verify using each implementation and the same private-key file.
        sample = root / "cross_key_sample.bin"
        sample.write_bytes(bytes(range(37)))
        for key in (provider_key, bee2evp_key):
            for sign_label, signer, sign_backend, sign_env in (
                ("provider", provider_openssl, provider_backend, None),
                ("bee2evp", bee2evp_openssl, bee2evp_backend, bee2evp_env),
            ):
                signature = root / f"{key.stem}-{sign_label}.sig"
                run_checked([signer, "dgst", *sign_backend, f"-{digest}",
                             "-sign", str(key), "-out", str(signature),
                             str(sample)], sign_env)
                for verifier, verify_backend, verify_env in (
                    (provider_openssl, provider_backend, None),
                    (bee2evp_openssl, bee2evp_backend, bee2evp_env),
                ):
                    run_checked([verifier, "dgst", *verify_backend, f"-{digest}",
                                 "-prverify", str(key), "-signature",
                                 str(signature), str(sample)], verify_env)

        # Migrate an encrypted PKCS#8 between toolchains. Use a standard
        # PBES2 cipher here: the provider's BELT-KWP profile wraps a raw
        # scalar, rather than a whole PKCS#8 PrivateKeyInfo.
        password = "pass:bee2-interop-fixture-only"
        toolchains = (
            ("provider", provider_openssl, provider_backend, None, provider_key),
            ("bee2evp", bee2evp_openssl, bee2evp_backend, bee2evp_env, bee2evp_key),
        )
        # Always use a distinct leaf key, even when the provider also owns the root.
        leaf_key = root / "chain-leaf.key"
        leaf_csr = root / "chain-leaf.csr"
        run_checked([provider_openssl, "genpkey", *provider_backend,
                     "-algorithm", provider_alg, "-out", str(leaf_key)])
        run_checked([provider_openssl, "req", *provider_backend, f"-{digest}", "-new",
                     "-key", str(leaf_key), "-subj", "/CN=bee2.example.invalid",
                     "-out", str(leaf_csr)])
        check_mixed_chain(root, toolchains, leaf_csr, digest, days)

        for (src_name, src, src_opts, src_env, key), (dst_name, dst, dst_opts, dst_env, _) in (
            toolchains, tuple(reversed(toolchains))
        ):
            locked = root / f"{src_name}-encrypted.pem"
            run_checked([src, "pkey", *src_opts, "-in", str(key), "-aes-256-cbc",
                         "-passout", password, "-out", str(locked)], src_env)
            if not locked.read_bytes().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"):
                raise RuntimeError(f"{src_name} did not emit encrypted PKCS#8")
            wrong = subprocess.run(
                [dst, "pkey", *dst_opts, "-in", str(locked), "-pubout",
                 "-passin", "pass:wrong-fixture-password"],
                capture_output=True, env=dst_env)
            if not wrong.returncode:
                raise RuntimeError(f"{dst_name} accepted the wrong PKCS#8 password")
            sig = root / f"{dst_name}-from-{src_name}-locked.sig"
            run_checked([dst, "dgst", *dst_opts, f"-{digest}", "-sign", str(locked),
                         "-passin", password, "-out", str(sig), str(sample)], dst_env)
            original_pub = root / f"{key.stem}-{src_name}.pub"
            run_checked([src, "dgst", *src_opts, f"-{digest}", "-verify",
                         str(original_pub), "-signature", str(sig), str(sample)], src_env)
            print(f"[OK] {src_name} → {dst_name}: AES-PBES2 PKCS#8, wrong password, sign/verify")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        raise
