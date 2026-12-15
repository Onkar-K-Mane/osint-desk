"""Encrypted key backup (osint.keyvault) and the Colab Drive hand-over (osint.colab)."""

from __future__ import annotations

import base64
import json
import sqlite3

import pytest
from fastapi.testclient import TestClient

from osint import access, keyvault
from osint.config import read_secrets_map, write_secret

PW = "backup password 99"
KEYS = {"VT_API_KEY": "vt-secret-1", "ANTHROPIC_API_KEY": "sk-ant-secret-2"}


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    for name in keyvault.secret_names():
        monkeypatch.delenv(name, raising=False)
        write_secret(name, "")
    for k, v in KEYS.items():
        write_secret(k, v)
    yield
    for name in keyvault.secret_names():
        write_secret(name, "")


def _clear():
    for name in keyvault.secret_names():
        write_secret(name, "")


def test_round_trip_restores_every_key():
    blob, names = keyvault.export_backup(PW)
    assert names == sorted(KEYS)
    for value in KEYS.values():
        assert value.encode() not in blob  # encrypted, not just encoded
    doc = json.loads(blob)
    assert doc["format"] == "osint-desk-keys" and doc["names"] == sorted(KEYS)
    _clear()
    assert keyvault.restore_backup(blob, PW) == sorted(KEYS)
    stored = read_secrets_map()
    assert all(stored[k] == v for k, v in KEYS.items())


def test_wrong_password_and_tampering_are_refused():
    blob, _ = keyvault.export_backup(PW)
    with pytest.raises(keyvault.VaultError, match="Wrong password"):
        keyvault.read_backup(blob, PW + "x")
    doc = json.loads(blob)
    raw = bytearray(base64.b64decode(doc["ciphertext"]))
    raw[0] ^= 1
    doc["ciphertext"] = base64.b64encode(bytes(raw)).decode()
    with pytest.raises(keyvault.VaultError, match="Wrong password"):
        keyvault.read_backup(json.dumps(doc).encode(), PW)


def test_garbage_and_hostile_parameters_are_refused():
    with pytest.raises(keyvault.VaultError, match="not an OSINT Desk key backup"):
        keyvault.read_backup(b"hello", PW)
    blob, _ = keyvault.export_backup(PW)
    doc = json.loads(blob)
    doc["kdf"]["n"] = 2**22  # would need gigabytes of memory
    with pytest.raises(keyvault.VaultError, match="parameters"):
        keyvault.read_backup(json.dumps(doc).encode(), PW)
    with pytest.raises(keyvault.VaultError, match="too large"):
        keyvault.read_backup(b"x" * (keyvault.MAX_FILE_BYTES + 1), PW)


def test_only_known_secret_names_are_restored(monkeypatch):
    monkeypatch.setattr(keyvault, "current_secrets", lambda: {"VT_API_KEY": "v", "PATH": "/evil", "OSINT_DATA_DIR": "/tmp/x"})
    blob, _ = keyvault.export_backup(PW)
    assert keyvault.read_backup(blob, PW) == {"VT_API_KEY": "v"}


def test_short_password_and_nothing_to_save():
    with pytest.raises(keyvault.VaultError, match="at least 12"):
        keyvault.export_backup("short")
    _clear()
    with pytest.raises(keyvault.VaultError, match="no keys"):
        keyvault.export_backup(PW)


def test_backup_covers_ai_keys_and_the_access_passphrase():
    names = keyvault.secret_names()
    for n in ("OPENAI_API_KEY", "GEMINI_API_KEY", "XAI_API_KEY", "ANTHROPIC_API_KEY", "DEEPSEEK_API_KEY", "OSINT_ACCESS_KEY", "VT_API_KEY", "PULSEDIVE_API_KEY"):
        assert n in names


def _client():
    from osint.app import create_app

    client = TestClient(create_app())
    return client, {"X-CSRF-Token": client.get("/api/session").json()["csrf"]}


def test_api_backup_and_restore():
    from osint.app import create_app

    assert TestClient(create_app()).post("/api/keys/backup", json={"password": PW}).status_code == 403  # no CSRF token
    client, h = _client()
    r = client.post("/api/keys/backup", json={"password": PW}, headers=h)
    assert r.status_code == 200
    assert r.headers["content-disposition"].startswith("attachment; filename=osint-desk-keys-")
    assert r.headers["cache-control"] == "no-store" and r.headers["x-key-count"] == "2"
    assert all(v not in r.text for v in KEYS.values())
    _clear()
    bad = client.post("/api/keys/restore", json={"password": "nope nope nope", "backup": r.text}, headers=h)
    assert bad.status_code == 400 and "Wrong password" in bad.json()["error"]
    ok = client.post("/api/keys/restore", json={"password": PW, "backup": r.text}, headers=h)
    assert ok.json() == {"restored": sorted(KEYS)}
    assert all(v not in ok.text for v in KEYS.values())
    assert read_secrets_map()["VT_API_KEY"] == KEYS["VT_API_KEY"]


def test_restoring_a_passphrase_keeps_this_browser_signed_in():
    from osint.app import create_app

    write_secret(access.ACCESS_ENV, "old passphrase 1234")
    blob, _ = keyvault.export_backup(PW)
    write_secret(access.ACCESS_ENV, "different passphrase 5678")
    client = TestClient(create_app(), headers={"X-Access-Key": "different passphrase 5678"})
    h = {"X-CSRF-Token": client.get("/api/session").json()["csrf"]}
    r = client.post("/api/keys/restore", json={"password": PW, "backup": blob.decode()}, headers=h)
    assert r.status_code == 200 and access.access_key() == "old passphrase 1234"
    assert access.COOKIE_NAME in r.headers.get("set-cookie", "")


def test_providers_page_offers_backup_and_warns_on_colab(monkeypatch):
    monkeypatch.delenv("COLAB_RELEASE_TAG", raising=False)
    client, _ = _client()
    page = client.get("/providers").text
    assert 'id="kv-download"' in page and 'id="kv-restore"' in page
    assert "Colab wipes" not in page
    monkeypatch.setenv("COLAB_RELEASE_TAG", "release-x")
    assert "Colab wipes" in client.get("/providers").text


# ---- Colab: hand existing data to the Drive folder --------------------------------


def test_adopt_local_data_copies_once_and_never_overwrites(tmp_path):
    from osint.colab import adopt_local_data

    src, dest = tmp_path / "local", tmp_path / "drive"
    src.mkdir()
    (src / "secrets.env").write_text('VT_API_KEY="abc"\n')
    (src / "ai.json").write_text("{}")
    with sqlite3.connect(src / "osint.sqlite3") as c:
        c.execute("create table t(x)")
        c.execute("insert into t values (42)")
    copied = adopt_local_data(src, dest)
    assert set(copied) == {"secrets.env", "ai.json", "osint.sqlite3"}
    with sqlite3.connect(dest / "osint.sqlite3") as c:
        assert c.execute("select x from t").fetchone()[0] == 42
    assert oct((dest / "secrets.env").stat().st_mode & 0o777) == "0o600"
    (src / "secrets.env").write_text('VT_API_KEY="changed"\n')
    assert adopt_local_data(src, dest) == []  # destination already has keys
    assert "abc" in (dest / "secrets.env").read_text()
    assert adopt_local_data(src, src) == []
