#!/usr/bin/env python3
"""Verify a detached Ed25519 catalog signature the way the Vial app does.

Public key: VIAL_CATALOG_PUBLIC_KEY (Base64 of the 32 raw bytes,
ResearchCatalogTrust.publicKeyBase64). Signature: Base64 of 64 raw bytes over
the exact catalog file bytes. Exit 0 on success, 1 otherwise.
"""
import argparse
import base64
import os
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--catalog", required=True)
    p.add_argument("--signature", required=True)
    args = p.parse_args()
    raw_key = base64.b64decode(os.environ["VIAL_CATALOG_PUBLIC_KEY"], validate=True)
    if len(raw_key) != 32:
        sys.exit("public key is not 32 bytes")
    with open(args.signature, "rb") as f:
        sig = base64.b64decode(f.read().strip(), validate=True)
    with open(args.catalog, "rb") as f:
        payload = f.read()
    try:
        Ed25519PublicKey.from_public_bytes(raw_key).verify(sig, payload)
    except InvalidSignature:
        print("signature INVALID")
        return 1
    print("signature valid")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
