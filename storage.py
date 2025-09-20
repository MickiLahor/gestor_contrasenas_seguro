from __future__ import annotations
import sqlite3, json, time
from typing import Optional, Dict, Any, List, Tuple
from crypto_utils import CipherBundle, b64e, b64d

DB_PATH = "vault.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS secrets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  site TEXT NOT NULL,
  username TEXT,
  note TEXT,
  nonce TEXT NOT NULL,
  ciphertext TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_secrets_site ON secrets(site);
"""

def connect():
    con = sqlite3.connect(DB_PATH)
    con.execute("PRAGMA journal_mode=WAL")
    con.executescript(SCHEMA)
    return con

def get_meta(con, key: str) -> Optional[str]:
    cur = con.execute("SELECT value FROM meta WHERE key=?", (key,))
    row = cur.fetchone()
    return row[0] if row else None

def set_meta(con, key: str, value: str) -> None:
    con.execute("INSERT OR REPLACE INTO meta(key,value) VALUES(?,?)", (key, value))
    con.commit()

def init_store(master_salt_b64: str, master_key_verifier_b64: str) -> None:
    con = connect()
    set_meta(con, "master_salt", master_salt_b64)
    set_meta(con, "master_key_verifier", master_key_verifier_b64)
    con.close()

# --- CRUD ---
def site_exists(con, site: str) -> bool:
    cur = con.execute("SELECT 1 FROM secrets WHERE site=?", (site,))
    return cur.fetchone() is not None

def add_secret(con, site: str, username: str, note: str, bundle: CipherBundle) -> None:
    now = int(time.time())
    con.execute(
        "INSERT INTO secrets(site, username, note, nonce, ciphertext, created_at) VALUES(?,?,?,?,?,?)",
        (site, username, note, b64e(bundle.nonce), b64e(bundle.ciphertext), now)
    )
    con.commit()

def get_secret(con, site: str) -> Optional[Dict[str, Any]]:
    cur = con.execute("SELECT site, username, note, nonce, ciphertext FROM secrets WHERE site=?", (site,))
    row = cur.fetchone()
    if not row:
        return None
    return {"site": row[0], "username": row[1], "note": row[2], "nonce": row[3], "ciphertext": row[4]}

def search_secrets(con, term: str) -> List[Tuple[int, str, str, int]]:
    like = f"%{term}%"
    cur = con.execute("SELECT id, site, username, created_at FROM secrets WHERE site LIKE ? OR username LIKE ? ORDER BY site", (like, like))
    return list(cur.fetchall())

def list_secrets(con) -> List[Tuple[int, str, str, int]]:
    cur = con.execute("SELECT id, site, username, created_at FROM secrets ORDER BY site")
    return list(cur.fetchall())

def delete_secret(con, site: str) -> int:
    cur = con.execute("DELETE FROM secrets WHERE site=?", (site,))
    con.commit()
    return cur.rowcount

def export_vault(con) -> bytes:
    data = {}
    data["meta"] = dict(con.execute("SELECT key, value FROM meta"))
    data["secrets"] = [dict(zip(["id","site","username","note","nonce","ciphertext","created_at"], row))
                       for row in con.execute("SELECT id, site, username, note, nonce, ciphertext, created_at FROM secrets")]
    return json.dumps(data).encode("utf-8")

def import_vault(con, blob: bytes) -> None:
    # Validación básica del payload
    data = json.loads(blob.decode("utf-8"))
    if not isinstance(data, dict) or "meta" not in data or "secrets" not in data:
        raise ValueError("Formato de backup inválido: faltan claves requeridas")
    if not isinstance(data["meta"], dict) or not isinstance(data["secrets"], list):
        raise ValueError("Formato de backup inválido: tipos incorrectos")
    con.execute("DELETE FROM meta")
    con.execute("DELETE FROM secrets")
    for k,v in data["meta"].items():
        set_meta(con, k, v)
    for s in data["secrets"]:
        if not all(k in s for k in ("id","site","username","note","nonce","ciphertext","created_at")):
            raise ValueError("Registro de secreto incompleto en backup")
        con.execute(
            "INSERT INTO secrets(id, site, username, note, nonce, ciphertext, created_at) VALUES(?,?,?,?,?,?,?)",
            (s["id"], s["site"], s["username"], s["note"], s["nonce"], s["ciphertext"], s["created_at"])
        )
    con.commit()

def update_secret(con, site: str, new_username: str=None, new_note: str=None, new_bundle: CipherBundle=None) -> int:
    fields = []
    params = []
    if new_username is not None:
        fields.append("username=?")
        params.append(new_username)
    if new_note is not None:
        fields.append("note=?")
        params.append(new_note)
    if new_bundle is not None:
        fields.append("nonce=?")
        fields.append("ciphertext=?")
        from crypto_utils import b64e as _b64e
        params.append(_b64e(new_bundle.nonce))
        params.append(_b64e(new_bundle.ciphertext))
    if not fields:
        return 0
    params.append(site)
    con.execute(f"UPDATE secrets SET {', '.join(fields)} WHERE site=?", params)
    con.commit()
    return con.total_changes


