"""SQLite stores for relay ciphertext and account-scoped local vaults."""

import sqlite3
from pathlib import Path

from . import protocol as wire


def _connect(path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    db.execute("PRAGMA journal_mode = WAL")
    return db


class RelayStore:
    def __init__(self, path):
        self.db = _connect(path)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                name TEXT PRIMARY KEY, salt BLOB NOT NULL, verifier BLOB NOT NULL, public_key BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS messages (
                seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE,
                sender TEXT NOT NULL REFERENCES users(name), recipient TEXT NOT NULL REFERENCES users(name),
                envelope BLOB NOT NULL
            );
            CREATE INDEX IF NOT EXISTS outgoing ON messages(sender, seq);
            CREATE INDEX IF NOT EXISTS incoming ON messages(recipient, seq);
        """)

    def close(self):
        self.db.close()

    def user(self, name):
        return self.db.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchone()

    def register(self, name, salt, verifier, public):
        with self.db:
            return self.db.execute(
                "INSERT INTO users VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING",
                (name, salt, verifier, public),
            ).rowcount == 1

    def directory(self, name, after):
        return self.db.execute(
            "SELECT name, public_key FROM users WHERE name != ? AND name > ? ORDER BY name LIMIT ?",
            (name, after, wire.DIRECTORY_PAGE + 1),
        ).fetchall()

    def append(self, value):
        packed = wire.canonical(value)
        with self.db:
            previous = self.db.execute("SELECT seq, envelope FROM messages WHERE id = ?", (value["id"],)).fetchone()
            if previous:
                if previous["envelope"] != packed:
                    raise wire.ProtocolError("Message ID is already in use.")
                return previous["seq"], False
            row = self.db.execute(
                "INSERT INTO messages(id, sender, recipient, envelope) VALUES (?, ?, ?, ?)",
                (value["id"], value["sender"], value["recipient"], packed),
            )
            return row.lastrowid, True

    def history(self, name, after):
        return self.db.execute(
            "SELECT seq, envelope FROM messages WHERE seq > ? AND (sender = ? OR recipient = ?) ORDER BY seq LIMIT ?",
            (after, name, name, wire.PAGE_SIZE + 1),
        ).fetchall()


class LocalStore:
    def __init__(self, path):
        self.db = _connect(path)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS state (
                id INTEGER PRIMARY KEY CHECK(id = 1), vault BLOB, cursor INTEGER NOT NULL DEFAULT 0
            );
            INSERT INTO state(id) VALUES (1) ON CONFLICT DO NOTHING;
            CREATE TABLE IF NOT EXISTS contacts (name TEXT PRIMARY KEY, public_key BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS history (
                id TEXT PRIMARY KEY, seq INTEGER NOT NULL UNIQUE, peer TEXT NOT NULL, envelope BLOB NOT NULL
            );
            CREATE INDEX IF NOT EXISTS peer_history ON history(peer, seq);
            CREATE TABLE IF NOT EXISTS outbox (
                id TEXT PRIMARY KEY, peer TEXT NOT NULL, envelope BLOB NOT NULL, failure TEXT
            );
        """)

    def close(self):
        self.db.close()

    def vault(self):
        return self.db.execute("SELECT vault FROM state WHERE id = 1").fetchone()[0]

    def save_vault(self, blob):
        with self.db:
            self.db.execute("UPDATE state SET vault = ? WHERE id = 1 AND vault IS NULL", (blob,))
        return self.vault()

    def contacts(self):
        return {row["name"]: row["public_key"] for row in self.db.execute("SELECT * FROM contacts")}

    def pin(self, name, public):
        with self.db:
            self.db.execute("INSERT INTO contacts VALUES (?, ?) ON CONFLICT DO NOTHING", (name, public))
            if self.db.execute("SELECT public_key FROM contacts WHERE name = ?", (name,)).fetchone()[0] != public:
                raise wire.ProtocolError("A different identity is already verified for this user.")

    def cursor(self):
        return self.db.execute("SELECT cursor FROM state WHERE id = 1").fetchone()[0]

    def save_page(self, messages, name, last):
        with self.db:
            for seq, value in messages:
                peer = value.get("room", value["recipient"] if value["sender"] == name else value["sender"])
                packed = wire.canonical(value)
                self.db.execute("INSERT INTO history VALUES (?, ?, ?, ?) ON CONFLICT(id) DO NOTHING",
                                (value["id"], seq, peer, packed))
                self.db.execute("DELETE FROM outbox WHERE id = ? AND envelope = ?", (value["id"], packed))
            self.db.execute("UPDATE state SET cursor = max(cursor, ?) WHERE id = 1", (last,))

    def enqueue(self, value):
        with self.db:
            self.db.execute("INSERT INTO outbox(id, peer, envelope) VALUES (?, ?, ?)",
                            (value["id"], value["recipient"], wire.canonical(value)))

    def pending(self):
        return self.db.execute("SELECT envelope FROM outbox WHERE failure IS NULL ORDER BY rowid").fetchall()

    def fail(self, msg_id, reason):
        with self.db:
            self.db.execute("UPDATE outbox SET failure = ? WHERE id = ?", (reason, msg_id))

    def conversation(self, peer, before=None, limit=50):
        upper = "" if before is None else " AND seq < ?"
        args = (peer, limit) if before is None else (peer, before, limit)
        rows = self.db.execute(
            "SELECT seq, envelope FROM history WHERE peer = ?" + upper + " ORDER BY seq DESC LIMIT ?", args
        ).fetchall()
        pending = []
        if before is None:
            pending = self.db.execute(
                "SELECT envelope, failure FROM outbox WHERE peer = ? ORDER BY rowid", (peer,)
            ).fetchall()
        return rows, pending
