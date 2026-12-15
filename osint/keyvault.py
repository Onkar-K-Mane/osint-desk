"""Encrypted backup of the desk's secrets, so keys survive a wiped runtime (e.g. Colab).

The backup is one JSON file: scrypt (N=2^15, r=8, p=1) turns the analyst's backup password
into a 256-bit key, and AES-256-GCM encrypts the key/value map with a fixed associated-data
label. Only known secret names are exported or restored (API source keys, AI provider keys,
the access passphrase), never arbitrary environment variables. Values never touch SQLite,
logs, or responses; restore reports names only.
"""

from __future__ import annotations

import base64
import json
import os
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from osint.config import APP_VERSION, read_secrets_map, write_secret

FORMAT = "osint-desk-keys"
VERSION = 1
AAD = b"osint-desk-keys-v1"
MIN_PASSWORD = 12
MAX_FILE_BYTES = 256 * 1024
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**15, 8, 1


class VaultError(Exception):
    pass


def secret_names() -> list[str]:
    """Every secret the desk knows about, and only those."""
    from osint.access import ACCESS_ENV
    from osint.ai_providers import KEY_ENVS
    from osint.registry import get_registry

    names = {s.key_env for s in get_registry().sources.values() if s.key_env}
    return sorted(names | set(KEY_ENVS) | {ACCESS_ENV})


def current_secrets() -> dict[str, str]:
    """Known secrets that have a value, from secrets.env first, then the environment."""
    stored = read_secrets_map()
    out = {}
    for name in secret_names():
        value = (stored.get(name) or os.environ.get(name) or "").strip()
        if value:
            out[name] = value
    return out


def _kdf(password: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P).derive(password.encode("utf-8"))


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def export_backup(password: str) -> tuple[bytes, list[str]]:
    """Returns (file bytes, names included)."""
    if len(password or "") < MIN_PASSWORD:
        raise VaultError(f"Use a backup password of at least {MIN_PASSWORD} characters.")
    secrets = current_secrets()
    if not secrets:
        raise VaultError("There are no keys to back up yet.")
    salt, nonce = os.urandom(16), os.urandom(12)
    plaintext = json.dumps({"secrets": secrets, "created": int(time.time())}).encode("utf-8")
    ciphertext = AESGCM(_kdf(password, salt)).encrypt(nonce, plaintext, AAD)
    doc = {
        "format": FORMAT,
        "version": VERSION,
        "app_version": APP_VERSION,
        "kdf": {"name": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P, "salt": _b64(salt)},
        "cipher": {"name": "AES-256-GCM", "nonce": _b64(nonce)},
        "names": sorted(secrets),  # which keys are inside, so the file is recognisable; no values
        "ciphertext": _b64(ciphertext),
    }
    return json.dumps(doc, indent=2).encode("utf-8"), sorted(secrets)


def read_backup(blob: bytes, password: str) -> dict[str, str]:
    """Decrypts a backup and returns only the known secret names it holds."""
    if len(blob) > MAX_FILE_BYTES:
        raise VaultError("That file is too large to be a key backup.")
    try:
        doc = json.loads(blob.decode("utf-8"))
        if doc.get("format") != FORMAT or int(doc.get("version", 0)) != VERSION:
            raise VaultError("This is not an OSINT Desk key backup.")
        kdf, cipher = doc["kdf"], doc["cipher"]
        if kdf.get("name") != "scrypt" or cipher.get("name") != "AES-256-GCM":
            raise VaultError("Unsupported backup format.")
        # Parameters come from the file but are bounded, so a crafted file cannot exhaust memory.
        n, r, p = int(kdf["n"]), int(kdf["r"]), int(kdf["p"])
        if not (2**14 <= n <= 2**17 and 1 <= r <= 16 and 1 <= p <= 4):
            raise VaultError("Unsupported backup parameters.")
        salt = base64.b64decode(kdf["salt"])
        nonce = base64.b64decode(cipher["nonce"])
        ciphertext = base64.b64decode(doc["ciphertext"])
    except VaultError:
        raise
    except Exception as exc:
        raise VaultError("This is not an OSINT Desk key backup.") from exc
    key = Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive((password or "").encode("utf-8"))
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, AAD)
    except InvalidTag as exc:
        raise VaultError("Wrong password, or the file was changed.") from exc
    data = json.loads(plaintext.decode("utf-8"))
    allowed = set(secret_names())
    secrets = data.get("secrets") or {}
    return {k: str(v).strip() for k, v in secrets.items() if k in allowed and isinstance(v, str) and v.strip()}


def restore_backup(blob: bytes, password: str) -> list[str]:
    """Writes the backup's keys to secrets.env. Returns the names restored."""
    secrets = read_backup(blob, password)
    for name, value in sorted(secrets.items()):
        write_secret(name, value)
    return sorted(secrets)
