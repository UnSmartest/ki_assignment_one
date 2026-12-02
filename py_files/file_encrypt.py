#!/usr/bin/env python3
"""Read-only helper for migrating legacy encrypted uploads.

New uploads are encrypted in the browser. This script only decrypts files
written by older versions of the application.
"""
import sys
import time
from pathlib import Path

from Crypto.Cipher import AES

from crypto_logger import log_crypto, update_stats
from legacy_keys import load_legacy_keys

BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent
ENCRYPTED_DIR = PROJECT_ROOT / "encrypted"


def decrypt_aes_ctr(data: bytes, key: bytes) -> bytes:
    nonce, ciphertext = data[:8], data[8:]
    return AES.new(key, AES.MODE_CTR, nonce=nonce).decrypt(ciphertext)


def decrypt_file_for_user(username: str, filename: str):
    if Path(username).name != username or Path(filename).name != filename:
        print("BAD_NAME", file=sys.stderr)
        sys.exit(1)
    src = ENCRYPTED_DIR / "AES" / f"{username}_{filename}.aes.enc"
    if not src.exists():
        print(f"NOT_FOUND:{filename}", file=sys.stderr)
        sys.exit(1)

    keys = load_legacy_keys()
    enc = src.read_bytes()
    start = time.perf_counter()
    raw = decrypt_aes_ctr(enc, keys["AES"])
    dur = time.perf_counter() - start

    log_crypto("Decryption", "AES", f"{username}:{filename}", len(raw), dur)
    update_stats()
    sys.stdout.buffer.write(raw)
    sys.stdout.buffer.flush()


def main():
    if len(sys.argv) < 4:
        return
    if sys.argv[1] == "decrypt_file":
        decrypt_file_for_user(sys.argv[2], sys.argv[3])


if __name__ == "__main__":
    main()
