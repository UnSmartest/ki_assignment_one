#!/usr/bin/env python3
"""Read-only helpers for migrating legacy encrypted user data.

New accounts and new sections are encrypted in the browser. This module only
decrypts data written by older versions of the application.
"""
import sys
import json
import re
import time
import base64
import hmac
from pathlib import Path

from Crypto.Cipher import AES, ARC4, DES

from crypto_logger import log_crypto, update_stats
from legacy_keys import load_legacy_keys

BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent
DATA_DIR = PROJECT_ROOT / "data"

SECTIONS = ("personal", "academic", "parent", "documents")
METHODS = ("AES", "DES", "RC4")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


def check_username(username: str):
    if not USERNAME_RE.match(username or ""):
        raise ValueError("Invalid username")


def section_file(username: str, section: str, method: str) -> Path:
    return DATA_DIR / f"{username}.{section}.{method.lower()}.enc"


def decrypt_aes_ctr(data: bytes, key: bytes) -> bytes:
    nonce, ciphertext = data[:8], data[8:]
    return AES.new(key, AES.MODE_CTR, nonce=nonce).decrypt(ciphertext)


def decrypt_des_ctr(data: bytes, key: bytes) -> bytes:
    nonce, ciphertext = data[:4], data[4:]
    return DES.new(key, DES.MODE_CTR, nonce=nonce).decrypt(ciphertext)


def decrypt_rc4(data: bytes, key: bytes) -> bytes:
    return ARC4.new(key).decrypt(data)


def decrypt_user_data(username: str, method: str = "AES") -> dict:
    check_username(username)
    if method not in METHODS:
        raise ValueError(method)

    keys = load_legacy_keys()
    decryptors = {
        "AES": lambda data: decrypt_aes_ctr(data, keys["AES"]),
        "DES": lambda data: decrypt_des_ctr(data, keys["DES"]),
        "RC4": lambda data: decrypt_rc4(data, keys["RC4"]),
    }

    sections = {}
    for section in SECTIONS:
        legacy_file = section_file(username, section, method)
        if not legacy_file.exists():
            continue
        enc = legacy_file.read_bytes()
        start = time.perf_counter()
        raw = decryptors[method](enc)
        duration = time.perf_counter() - start
        log_crypto("Decryption", method, f"{username}_{section}", len(raw), duration)
        sections[section] = json.loads(raw.decode("utf-8"))

    if not sections:
        raise FileNotFoundError(f"No {method} encrypted data for {username}")
    update_stats()
    return {"sections": sections}


def check_password(username: str, enc_b64: str, password: str) -> bool:
    check_username(username)
    keys = load_legacy_keys()
    enc = base64.b64decode(enc_b64)
    start = time.perf_counter()
    raw = decrypt_aes_ctr(enc, keys["AES"])
    duration = time.perf_counter() - start
    log_crypto("Decryption", "AES", f"{username}_password", len(raw), duration)
    update_stats()
    return hmac.compare_digest(raw, password.encode("utf-8"))


def read_stdin() -> str:
    return sys.stdin.buffer.read().decode("utf-8")


def main():
    if len(sys.argv) < 2:
        return
    cmd = sys.argv[1]
    try:
        if cmd == "decrypt_user" and len(sys.argv) >= 3:
            method = sys.argv[3] if len(sys.argv) >= 4 else "AES"
            print(json.dumps(decrypt_user_data(sys.argv[2], method)))
        elif cmd == "check_password" and len(sys.argv) >= 4:
            print("OK" if check_password(sys.argv[2], sys.argv[3], read_stdin()) else "FAIL")
        else:
            print(json.dumps({"error": "bad command"}))
            sys.exit(2)
    except Exception as exc:
        print(json.dumps({"error": str(exc)}))
        sys.exit(1)


if __name__ == "__main__":
    main()
