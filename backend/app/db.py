from __future__ import annotations
import json
import sqlite3
import threading
import time
from typing import Any, Optional

from .models import Route, Probe

_lock = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS routes(
  domain TEXT PRIMARY KEY, mode TEXT NOT NULL, target TEXT, dns TEXT,
  source TEXT NOT NULL DEFAULT 'auto', note TEXT NOT NULL DEFAULT '', probe TEXT, updated_at REAL NOT NULL,
  expires_at REAL, prev TEXT, policy TEXT NOT NULL DEFAULT 'soft'
);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, kind TEXT NOT NULL, text TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS policies(mac TEXT PRIMARY KEY, policy TEXT NOT NULL);
"""


class Store:
    def __init__(self, path: str):
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        with _lock:
            self.conn.executescript(SCHEMA)
            cols = {r["name"] for r in self.conn.execute("PRAGMA table_info(routes)")}
            for col, typ in (("expires_at", "REAL"), ("prev", "TEXT"), ("policy", "TEXT NOT NULL DEFAULT 'soft'")):  # база от старых версий
                if col not in cols:
                    self.conn.execute(f"ALTER TABLE routes ADD COLUMN {col} {typ}")
            self.conn.commit()

    @staticmethod
    def _row(r) -> Route:
        return Route(
            domain=r["domain"], mode=r["mode"], target=r["target"], dns=r["dns"],
            source=r["source"], note=r["note"], updated_at=r["updated_at"],
            probe=Probe(**json.loads(r["probe"])) if r["probe"] else None,
            expires_at=r["expires_at"], prev=json.loads(r["prev"]) if r["prev"] else None,
            policy=r["policy"] or "soft",
        )

    def list(self, q: str = "", mode: Optional[str] = None) -> list[Route]:
        sql, args = "SELECT * FROM routes WHERE 1=1", []
        if q:
            sql += " AND domain LIKE ?"
            args.append(f"%{q.lower()}%")
        if mode:
            sql += " AND mode=?"
            args.append(mode)
        sql += " ORDER BY updated_at DESC, domain"
        with _lock:
            return [self._row(r) for r in self.conn.execute(sql, args)]

    def get(self, domain: str) -> Optional[Route]:
        with _lock:
            r = self.conn.execute("SELECT * FROM routes WHERE domain=?", (domain,)).fetchone()
        return self._row(r) if r else None

    def upsert(self, route: Route) -> Route:
        route.updated_at = time.time()
        with _lock:
            self.conn.execute(
                "INSERT INTO routes(domain,mode,target,dns,source,note,probe,updated_at,expires_at,prev,policy) VALUES(?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(domain) DO UPDATE SET mode=excluded.mode,target=excluded.target,dns=excluded.dns,"
                "source=excluded.source,note=excluded.note,probe=excluded.probe,updated_at=excluded.updated_at,"
                "expires_at=excluded.expires_at,prev=excluded.prev,policy=excluded.policy",
                (route.domain, route.mode, route.target, route.dns, route.source, route.note,
                 route.probe.model_dump_json() if route.probe else None, route.updated_at,
                 route.expires_at, json.dumps(route.prev) if route.prev else None, route.policy),
            )
            self.conn.commit()
        return route

    def delete(self, domain: str) -> bool:
        with _lock:
            cur = self.conn.execute("DELETE FROM routes WHERE domain=?", (domain,))
            self.conn.commit()
        return cur.rowcount > 0

    def count(self) -> int:
        with _lock:
            return self.conn.execute("SELECT COUNT(*) FROM routes").fetchone()[0]

    def clear_dns(self, name: str) -> int:
        """Снять привязку DNS у доменов, если сервер удалили."""
        with _lock:
            cur = self.conn.execute("UPDATE routes SET dns=NULL WHERE dns=?", (name,))
            self.conn.commit()
        return cur.rowcount

    # --- settings / events / policies ---
    def get_setting(self, key: str, default: Any = None) -> Any:
        with _lock:
            r = self.conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return json.loads(r["value"]) if r else default

    def set_setting(self, key: str, value: Any) -> None:
        with _lock:
            self.conn.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                              (key, json.dumps(value)))
            self.conn.commit()

    def add_event(self, kind: str, text: str) -> None:
        with _lock:
            self.conn.execute("INSERT INTO events(ts,kind,text) VALUES(?,?,?)", (time.time(), kind, text))
            self.conn.execute("DELETE FROM events WHERE id <= (SELECT MAX(id) FROM events) - 1000")
            self.conn.commit()

    def events(self, limit: int = 100, kind: Optional[str] = None) -> list[dict]:
        sql, args = "SELECT * FROM events", []
        if kind:
            sql += " WHERE kind=?"
            args.append(kind)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(limit)
        with _lock:
            return [dict(r) for r in self.conn.execute(sql, args)]

    def policies(self) -> dict[str, str]:
        with _lock:
            return {r["mac"]: r["policy"] for r in self.conn.execute("SELECT * FROM policies")}

    def set_policy(self, mac: str, policy: str) -> None:
        with _lock:
            if policy == "smart":
                self.conn.execute("DELETE FROM policies WHERE mac=?", (mac,))
            else:
                self.conn.execute("INSERT INTO policies(mac,policy) VALUES(?,?) ON CONFLICT(mac) DO UPDATE SET policy=excluded.policy", (mac, policy))
            self.conn.commit()
