"""Signed membership manifests and atomic relay of per-recipient group envelopes."""

import time

from Crypto.Hash import SHA256
from Crypto.Signature import pss

from . import crypto, protocol as wire
from .accounts import clean

MAX_MEMBERS = 12
MANIFEST_FIELDS = ("id", "owner", "epoch", "title", "description", "kind", "department", "announcement", "members")


def manifest(value):
    wire.fields(value, (*MANIFEST_FIELDS, "signature"))
    wire.message_id(value["id"])
    owner = wire.username(value["owner"])
    if (not wire.cursor(value["epoch"]) or value["kind"] not in ("group", "channel") or type(value["announcement"]) is not bool
            or (value["kind"] == "group" and (value["department"] or value["announcement"]))):
        raise wire.ProtocolError("Invalid group or channel settings.")
    clean(value["title"], "title")
    clean(value["description"], "description", 240, required=False)
    clean(value["department"], "department", required=False)
    members = value["members"]
    if not isinstance(members, list) or not 1 <= len(members) <= MAX_MEMBERS:
        raise wire.ProtocolError(f"Choose up to {MAX_MEMBERS} group members.")
    result = {}
    for entry in members:
        wire.fields(entry, ("name", "key"))
        name = wire.username(entry["name"])
        if name in result:
            raise wire.ProtocolError("A group member is duplicated.")
        result[name] = wire.fingerprint(entry["key"])
    if owner not in result:
        raise wire.ProtocolError("The room owner must remain a member.")
    wire.decode(value["signature"], wire.RSA_BYTES)
    return result


def _digest(value):
    return SHA256.new(b"SecureConnect room manifest v1\x00" + wire.canonical({field: value[field] for field in MANIFEST_FIELDS}))


def sign(value, key):
    value = {**value, "signature": wire.encode(pss.new(key).sign(_digest(value)))}
    manifest(value)
    return value


def verify(value, key, *, signing_key=None):
    members = manifest(value)
    if members[value["owner"]] != crypto.key_fingerprint(key):
        raise wire.ProtocolError("The room owner’s fingerprint has changed.")
    try:
        pss.new(signing_key or key).verify(_digest(value), wire.decode(value["signature"], wire.RSA_BYTES))
    except ValueError as exc:
        raise wire.ProtocolError("The room membership signature is invalid.") from exc
    return members


class Rooms:
    def __init__(self, store, accounts, signing_key=None):
        self.store, self.accounts, self.db = store, accounts, store.db
        self.signing_key = signing_key
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS rooms(id TEXT PRIMARY KEY, epoch INTEGER NOT NULL,
                owner TEXT NOT NULL REFERENCES accounts(name), manifest BLOB NOT NULL, created INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS room_members(room TEXT NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
                name TEXT NOT NULL REFERENCES accounts(name), departed INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(room,name));
            CREATE INDEX IF NOT EXISTS room_members_name ON room_members(name,room);
            CREATE TABLE IF NOT EXISTS room_events(id TEXT PRIMARY KEY, room TEXT NOT NULL REFERENCES rooms(id),
                sender TEXT NOT NULL REFERENCES accounts(name), batch BLOB NOT NULL);
        """)

    def list(self, name, after):
        if after:
            wire.message_id(after)
        entries = self.db.execute("""SELECT r.manifest, r.created, EXISTS(SELECT 1 FROM room_members departed
            WHERE departed.room=r.id AND departed.departed=1) AS frozen FROM rooms r JOIN room_members m ON m.room=r.id
            WHERE m.name=? AND m.departed=0 AND r.id>? ORDER BY r.id LIMIT 17""", (name, after)).fetchall()
        return {"items": [{"manifest": wire.parse(row["manifest"].decode("ascii")), "created": row["created"],
                           "frozen": bool(row["frozen"])} for row in entries[:16]], "more": len(entries) > 16}

    def save(self, value, name, key):
        members = verify(value, key, signing_key=self.signing_key(name) if self.signing_key else None)
        actor = self.accounts.by_name(name)
        old = self.db.execute("SELECT * FROM rooms WHERE id=?", (value["id"],)).fetchone()
        if (value["owner"] != name or (old and old["owner"] != name) or
                value["epoch"] != (old["epoch"] + 1 if old else 1)):
            raise wire.ProtocolError("Only the room owner can update its current membership.")
        if value["kind"] == "channel" and actor["role"] != "admin":
            raise wire.ProtocolError("Only an administrator can manage a professional channel.")
        for member, fingerprint in members.items():
            row = self.accounts.by_name(member)
            if not self.accounts.active(member) or crypto.key_fingerprint(crypto.public_key(row["public_key"])) != fingerprint:
                raise wire.ProtocolError("A member’s key or account is unavailable.")
            if value["department"] and member != name and row["department"] != value["department"]:
                raise wire.ProtocolError("A channel member does not belong to this department.")
        previous = {row[0] for row in self.db.execute("SELECT name FROM room_members WHERE room=?", (value["id"],))}
        with self.db:
            self.db.execute("""INSERT INTO rooms VALUES (?,?,?,?,?) ON CONFLICT(id) DO UPDATE
                SET epoch=excluded.epoch, manifest=excluded.manifest""",
                (value["id"], value["epoch"], name, wire.canonical(value), int(time.time())))
            self.db.execute("DELETE FROM room_members WHERE room=?", (value["id"],))
            self.db.executemany("INSERT INTO room_members(room,name) VALUES (?,?)", [(value["id"], member) for member in members])
        return previous | members.keys()

    def leave(self, identifier, name):
        wire.message_id(identifier)
        room = self.db.execute("SELECT owner FROM rooms WHERE id=?", (identifier,)).fetchone()
        if not room or name == room["owner"]:
            raise wire.ProtocolError("The room owner must manage membership from room settings.")
        with self.db:
            changed = self.db.execute("UPDATE room_members SET departed=1 WHERE room=? AND name=? AND departed=0",
                                      (identifier, name)).rowcount
            if not changed:
                raise wire.ProtocolError("This room is unavailable.")
        return {row[0] for row in self.db.execute("SELECT name FROM room_members WHERE room=?", (identifier,))}

    def post(self, values, sender, key):
        if not isinstance(values, list) or not 1 <= len(values) < MAX_MEMBERS:
            raise wire.ProtocolError("Invalid group message batch.")
        for value in values:
            if wire.envelope(value)["v"] != 2 or value["sender"] != sender:
                raise wire.ProtocolError("Invalid group sender or envelope version.")
        first = values[0]
        identifier, event, epoch = first["room"], first["event"], first["epoch"]
        if any((item["room"], item["event"], item["epoch"]) != (identifier, event, epoch) for item in values):
            raise wire.ProtocolError("A group message batch has inconsistent routing information.")
        previous = self.db.execute("SELECT batch FROM room_events WHERE id=?", (event,)).fetchone()
        recipients = {value["recipient"] for value in values}
        packed_batch = crypto.SHA256.new(wire.canonical(values)).digest()
        if previous:
            if previous["batch"] != packed_batch:
                raise wire.ProtocolError("This group message ID is already in use.")
            return set()
        room = self.db.execute("SELECT manifest,epoch FROM rooms WHERE id=?", (identifier,)).fetchone()
        if not room or room["epoch"] != epoch:
            raise wire.ProtocolError("Group membership changed. Refresh and send again.")
        current = wire.parse(room["manifest"].decode("ascii"))
        members = manifest(current)
        departed = self.db.execute("SELECT 1 FROM room_members WHERE room=? AND departed=1", (identifier,)).fetchone()
        sender_account = self.accounts.by_name(sender)
        if (departed or sender not in members or recipients != members.keys() - {sender} or len(recipients) != len(values)
                or (current["announcement"] and sender_account["role"] != "admin")):
            raise wire.ProtocolError("Group membership or posting access has changed.")
        for value in values:
            peer = self.accounts.by_name(value["recipient"])
            if (not self.accounts.active(value["recipient"]) or (current["department"] and peer["name"] != current["owner"]
                    and peer["department"] != current["department"])):
                raise wire.ProtocolError("A member no longer has access. Update the room membership.")
            crypto.verify_envelope(value, key, crypto.public_key(peer["public_key"]),
                                   signing_key=self.signing_key(sender) if self.signing_key else None)
            if value["sender_key"] != members[sender] or value["recipient_key"] != members[value["recipient"]]:
                raise wire.ProtocolError("A member’s verified identity has changed.")
        with self.db:
            self.db.execute("INSERT INTO room_events VALUES (?,?,?,?)", (event, identifier, sender, packed_batch))
            for value in values:
                if self.db.execute("SELECT 1 FROM messages WHERE id=?", (value["id"],)).fetchone():
                    raise wire.ProtocolError("A message ID is already in use.")
                self.db.execute("INSERT INTO messages(id,sender,recipient,envelope) VALUES (?,?,?,?)",
                                (value["id"], sender, value["recipient"], wire.canonical(value)))
        return recipients | {sender}
