"""Transactional scan checkpoint storage."""

import hashlib
import json
import os
import sqlite3
from typing import Any, Dict, Iterable, Set


def checkpoint_fingerprint(payload: Dict[str, Any]) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


class CheckpointStore:
    """Persist completed hosts without rewriting an ever-growing JSON document."""

    def __init__(self, path: str, fingerprint: str, *, resume: bool) -> None:
        self.path = os.path.abspath(path)
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        if os.path.islink(self.path):
            raise ValueError("Checkpoint path must not be a symbolic link")
        existed = os.path.exists(self.path)
        if not existed:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            fd = os.open(self.path, flags, 0o600)
            os.close(fd)
        os.chmod(self.path, 0o600)
        try:
            self.connection = sqlite3.connect(self.path)
            self.connection.execute("PRAGMA temp_store=MEMORY")
            self.connection.execute(
                "CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
            )
            self.connection.execute(
                "CREATE TABLE IF NOT EXISTS completed_hosts (ip TEXT PRIMARY KEY)"
            )
            stored = self._metadata("fingerprint")
            if existed and resume:
                if stored != fingerprint:
                    raise ValueError("Checkpoint does not match the current scan configuration")
            else:
                self.connection.execute("DELETE FROM completed_hosts")
                self.connection.execute(
                    "INSERT OR REPLACE INTO metadata(key, value) VALUES('fingerprint', ?)",
                    (fingerprint,),
                )
                self.connection.commit()
        except (sqlite3.Error, ValueError):
            connection = getattr(self, "connection", None)
            if connection is not None:
                connection.close()
            if not existed:
                try:
                    os.unlink(self.path)
                except OSError:
                    pass
            raise

    def _metadata(self, key: str) -> str:
        row = self.connection.execute(
            "SELECT value FROM metadata WHERE key = ?", (key,)
        ).fetchone()
        return str(row[0]) if row else ""

    def completed_hosts(self) -> Set[str]:
        return {
            str(row[0])
            for row in self.connection.execute("SELECT ip FROM completed_hosts")
        }

    def mark_completed(self, hosts: Iterable[str]) -> None:
        self.connection.executemany(
            "INSERT OR IGNORE INTO completed_hosts(ip) VALUES(?)",
            ((host,) for host in hosts),
        )
        self.connection.commit()

    def close(self) -> None:
        self.connection.close()

    def remove(self) -> None:
        self.close()
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            pass
