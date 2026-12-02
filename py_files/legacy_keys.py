import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent
LEGACY_KEYS_FILE = PROJECT_ROOT / "data" / "key" / "legacy_master_keys.json"


def load_legacy_keys():
    if not LEGACY_KEYS_FILE.exists():
        raise RuntimeError(
            "Legacy master keys are missing. Create data/key/legacy_master_keys.json "
            "with AES, DES, and RC4 entries before migrating legacy data."
        )

    try:
        data = json.loads(LEGACY_KEYS_FILE.read_text(encoding="utf-8"))
    except Exception as exc:
        raise RuntimeError("Legacy master keys file is not valid JSON") from exc

    keys = {
        "AES": str(data.get("AES", "")).encode("utf-8"),
        "DES": str(data.get("DES", "")).encode("utf-8"),
        "RC4": str(data.get("RC4", "")).encode("utf-8"),
    }
    if len(keys["AES"]) != 16 or len(keys["DES"]) != 8 or not keys["RC4"]:
        raise RuntimeError("Legacy master keys file has invalid key lengths")
    return keys
