#!/usr/bin/env python3
"""Sign a Vial research catalog with an Ed25519 private key.

The signature is detached: 64 raw Ed25519 bytes over the exact catalog file,
written as standard Base64 plus a newline. The iOS app checks that file with
CryptoKit Curve25519.Signing.PublicKey.isValidSignature(_:for:).

The private key is read from --key-file or from the VIAL_CATALOG_SIGNING_KEY
environment variable. This script does not generate a key and does not write
a private key. Key-generation steps are in the README under "Catalog signing".

Accepted private-key forms:
  - PKCS#8 or OpenSSH PEM (openssl genpkey -algorithm ED25519)
  - a raw 32-byte seed (CryptoKit Curve25519.Signing.PrivateKey.rawRepresentation)
  - Base64 or hex text of that 32-byte seed

Requires the `cryptography` package.
"""

from __future__ import annotations

import argparse
import base64
import os
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description="Sign a Vial research catalog (Ed25519, detached).")
    parser.add_argument("--catalog", type=Path, help="Catalog JSON file to sign, byte for byte.")
    parser.add_argument("--key-file", type=Path, help="Private key file. Omit to use VIAL_CATALOG_SIGNING_KEY.")
    parser.add_argument(
        "--output",
        type=Path,
        help="Signature path. Defaults to the catalog path plus .sig (catalog.json.sig).",
    )
    parser.add_argument(
        "--public-key",
        action="store_true",
        help="Print public_key_base64 for ResearchCatalogTrust.publicKeyBase64.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Sign and verify an in-memory payload. Writes nothing.",
    )
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return 0
    if args.catalog is None:
        parser.error("--catalog is required unless --self-test is set")

    key = load_private_key(read_key_material(args.key_file))
    payload = args.catalog.read_bytes()
    signature = key.sign(payload)
    if len(signature) != 64:
        sys.exit("Ed25519 signature was not 64 bytes.")

    output = args.output
    if output is None:
        output = args.catalog.parent / (args.catalog.name + ".sig")
    if args.key_file is not None and output.resolve() == args.key_file.resolve():
        sys.exit("Refusing to overwrite the private key file.")

    output.write_text(base64.b64encode(signature).decode("ascii") + "\n", encoding="ascii")
    print(f"wrote {output}")
    if args.public_key:
        print("public_key_base64=" + public_key_base64(key))
    return 0


def read_key_material(path: Path | None) -> bytes:
    if path is not None:
        return path.read_bytes()
    env = os.environ.get("VIAL_CATALOG_SIGNING_KEY", "").strip()
    if not env:
        sys.exit(
            "Pass --key-file or set VIAL_CATALOG_SIGNING_KEY. "
            "This script does not generate a private key."
        )
    return env.encode("ascii")


def load_private_key(blob: bytes):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_ssh_private_key

    stripped = blob.strip()
    if b"-----BEGIN " in stripped:
        if b"ENCRYPTED" in stripped.splitlines()[0]:
            sys.exit("Encrypted private keys are not supported. Use an unencrypted Ed25519 key outside this repo.")
        try:
            key = load_pem_private_key(stripped, password=None)
        except TypeError as error:
            sys.exit(f"Could not read the PEM private key ({error}).")
        except ValueError:
            try:
                key = load_ssh_private_key(stripped, password=None)
            except Exception as error:
                sys.exit(f"Could not read the PEM private key ({error}).")
        if not isinstance(key, Ed25519PrivateKey):
            sys.exit("The private key is not Ed25519.")
        return key

    if len(stripped) == 32:
        return Ed25519PrivateKey.from_private_bytes(stripped)

    try:
        text = stripped.decode("ascii")
    except UnicodeDecodeError:
        sys.exit("Private key file is neither a 32-byte seed nor text.")
    compact = "".join(text.split())
    seed = decode_seed(compact)
    if seed is None:
        sys.exit(
            "Could not read an Ed25519 private key. Expected a PEM file, a 32-byte seed, "
            "or Base64/hex of that seed."
        )
    return Ed25519PrivateKey.from_private_bytes(seed)


def decode_seed(compact: str) -> bytes | None:
    padded = compact + ("=" * ((4 - len(compact) % 4) % 4))
    try:
        decoded = base64.b64decode(padded, validate=True)
    except Exception:
        decoded = b""
    if len(decoded) == 32:
        return decoded
    try:
        decoded = bytes.fromhex(compact)
    except ValueError:
        return None
    if len(decoded) == 32:
        return decoded
    return None


def public_key_base64(key) -> str:
    from cryptography.hazmat.primitives import serialization

    raw = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(raw).decode("ascii")


def self_test() -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    message = b'{"version":1,"note":"in-memory self-test"}'
    signature = key.sign(message)
    key.public_key().verify(signature, message)
    if len(signature) != 64:
        sys.exit("self-test: signature length")
    raw_public = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    if len(raw_public) != 32:
        sys.exit("self-test: public key length")
    seed = key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    reloaded = load_private_key(base64.b64encode(seed))
    reloaded.public_key().verify(signature, message)
    reloaded = load_private_key(seed.hex().encode("ascii"))
    reloaded.public_key().verify(signature, message)
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    reloaded = load_private_key(pem)
    reloaded.public_key().verify(signature, message)
    if public_key_base64(reloaded) != base64.b64encode(raw_public).decode("ascii"):
        sys.exit("self-test: public key mismatch")
    print("ok")


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BrokenPipeError:
        raise SystemExit(0)
