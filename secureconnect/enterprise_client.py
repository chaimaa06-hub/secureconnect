"""Enterprise desktop services built on the existing encrypted chat session."""

import asyncio
import hashlib
import os
import tempfile
import time
from pathlib import Path
from uuid import uuid4

import aiohttp
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

from . import attachments, crypto, protocol as wire, rooms, windows_vault
from .accounts import email
from .client import Denied, DesktopSession, RemoteError
from .storage import LocalStore


class API:
    def __init__(self, deployment):
        _, self.authority = deployment.trust()
        self.origin = deployment.api
        self.http = aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=deployment.https_trust()),
                                         timeout=aiohttp.ClientTimeout(total=20), trust_env=False)

    async def request(self, route, data=None, token="", *, params=None):
        headers = {"Authorization": f"Bearer {token}"} if token else None
        try:
            async with self.http.request("POST" if data is not None else "GET", f"{self.origin}/api/{route}",
                                         json=data, params=params, headers=headers, allow_redirects=False) as response:
                result = await response.json()
                if response.status >= 300 or not isinstance(result, dict):
                    details = result.get("error", "The enterprise service rejected the request.") if isinstance(result, dict) else "Invalid server response."
                    raise RemoteError(str(details)[:300])
                return result
        except (aiohttp.ClientError, TimeoutError, OSError) as exc:
            raise RemoteError("Could not contact the enterprise service over verified HTTPS.") from exc

    async def close(self):
        await self.http.close()


class IdentityVault:
    def __init__(self, directory, authority):
        self.scope = hashlib.sha256(authority.encode()).hexdigest()
        self.directory = Path(directory) / "enterprise" / self.scope[:24]

    def purpose(self, name):
        return wire.canonical(["SecureConnect Enterprise identity", self.scope, email(name)])

    def storage(self, name):
        identifier = hashlib.sha256(self.purpose(name)).hexdigest()
        return LocalStore(self.directory / f"identity-{identifier[:32]}.sqlite3")

    def load(self, address, create=False, imported=None):
        store = self.storage(address)
        try:
            blob = store.vault()
            if blob is None:
                key = imported
                if key is None and create:
                    key = crypto.new_identity()
                if key is None:
                    raise Denied("This device has no identity for the account. Restore your encrypted identity backup.")
                encrypted = windows_vault.protect(key.export_key(format="DER", pkcs=8), self.purpose(address))
                blob = store.save_vault(encrypted)
            key = RSA.import_key(windows_vault.unprotect(blob, self.purpose(address)))
            if not key.has_private() or key.size_in_bits() != crypto.BITS:
                raise Denied("The identity in the Windows vault is invalid.")
            if imported is not None and crypto.key_fingerprint(imported) != crypto.key_fingerprint(key):
                raise Denied("This device already has a different identity saved for the account.")
            return key
        finally:
            store.close()

    def export(self, address, secret, path):
        key = self.load(address)
        data = crypto.lock_identity(key, wire.password(secret), self.purpose(address))
        with Path(path).open("xb") as output:
            output.write(data)

    def restore(self, address, secret, path):
        with Path(path).open("rb") as source:
            blob = source.read(4096)
        key = crypto.unlock_identity(blob, wire.password(secret), self.purpose(address))
        return self.load(address, imported=key)


async def verify_transport(socket, name, credential, token, key):
    async with asyncio.timeout(20):
        hello = wire.parse(await socket.recv())
        if hello.get("type") != "hello" or hello.get("v") != wire.VERSION:
            raise Denied("The SecureConnect relay is incompatible.")
        proof = crypto.sign_auth("enterprise", name, wire.decode(hello["challenge"], 32), key)
        await socket.send(wire.canonical({"type": "enterprise", "credential": credential, "token": token,
                                         "proof": wire.encode(proof)}).decode("ascii"))
        response = wire.parse(await socket.recv())
        if response.get("type") == "denied":
            raise Denied(str(response.get("error", "Sign-in was rejected."))[:300])
        if response.get("type") != "ready" or response.get("fingerprint") != crypto.key_fingerprint(key):
            raise Denied("The relay did not confirm your secure identity.")
        wire.decode(response["session"].replace("-", "+").replace("_", "/") + "=", 32)
        if response["profile"].get("name") != name:
            raise Denied("The relay returned a different account.")
        return response


class EnterpriseSession(DesktopSession):
    def __init__(self, deployment, api, vault, name, address, ticket, key, emit):
        super().__init__(None, vault.directory, emit)
        self.deployment, self.api, self.vault = deployment, api, vault
        self.name, self.address, self.ticket, self.key = name, address, ticket, key
        self.token = ""
        self.profile, self.directory_profile, self.rooms = {}, {}, {}
        self.transfers = {}
        self.visible = None
        self.room_epochs = {}
        self.room_rosters = {}

    async def run(self):
        context, authority = self.deployment.trust()
        self.store = LocalStore(self.vault.directory / (self.name + ".sqlite3"))
        try:
            self.store.db.executescript("""
                CREATE TABLE IF NOT EXISTS room_outbox(id TEXT PRIMARY KEY, room TEXT NOT NULL, batch BLOB NOT NULL, failure TEXT);
                CREATE TABLE IF NOT EXISTS room_epochs(id TEXT PRIMARY KEY, epoch INTEGER NOT NULL, hash TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS signed_room_history(id TEXT NOT NULL, epoch INTEGER NOT NULL,
                  manifest BLOB NOT NULL, PRIMARY KEY(id,epoch));
                CREATE TABLE IF NOT EXISTS preferences(peer TEXT PRIMARY KEY, pinned INTEGER DEFAULT 0, archived INTEGER DEFAULT 0,
                  muted INTEGER DEFAULT 0, last_read INTEGER DEFAULT 0, cut INTEGER DEFAULT 0, unread INTEGER DEFAULT 0);
            """)
            self.room_epochs = {row["id"]: (row["epoch"], row["hash"]) for row in
                                self.store.db.execute("SELECT * FROM room_epochs")}
            self.pins = {name: crypto.public_key(public) for name, public in self.store.contacts().items()}
            for row in self.store.db.execute("SELECT * FROM signed_room_history"):
                record = wire.parse(row["manifest"].decode("ascii"))
                owner = self.key if record["owner"] == self.name else self.pins.get(record["owner"])
                if owner:
                    try:
                        self.room_rosters[(row["id"], row["epoch"])] = rooms.verify(record, owner)
                    except wire.ProtocolError:
                        continue
            await self.reconnect(self.deployment.relay, context, authority)
        finally:
            for task in self.transfers.values():
                task.cancel()
            await asyncio.gather(*self.transfers.values(), return_exceptions=True)
            self.store.close()

    async def authenticate_transport(self, socket):
        response = await verify_transport(socket, self.name, "session" if self.token else "ticket",
                                          self.token or self.ticket, self.key)
        self.token, self.profile = response["session"], response["profile"]
        self.ticket = ""
        self.emit("profile", self.profile)

    async def on_connected(self, channel):
        await self.refresh_rooms(channel)

    async def on_changes(self, channel, events):
        if "rooms" in events:
            await self.refresh_rooms(channel)
            self.emit_conversation()

    async def refresh_directory(self, channel):
        profiles = {}
        after = ""
        while True:
            result = await self.api.request("directory", token=self.token, params={"after": after})
            for item in result["items"]:
                name = wire.username(item["name"])
                if name <= after:
                    raise wire.ProtocolError("Unexpected employee directory order.")
                profiles[name] = item
                after = name
            if not result["more"]:
                break
            if not result["items"]:
                raise wire.ProtocolError("Unexpected employee directory page.")
        self.directory_profile = profiles
        await super().refresh_directory(channel)

    def emit_directory(self):
        self.emit_list()

    async def refresh_rooms(self, channel):
        found = {}
        after = ""
        while True:
            result = await channel.request("rooms", after=after)
            for item in result["items"]:
                value = item["manifest"]
                roster = rooms.manifest(value)
                identifier = value["id"]
                if identifier <= after or self.name not in roster:
                    raise wire.ProtocolError("Unexpected group membership list.")
                after = identifier
                owner = self.key if value["owner"] == self.name else self.pins.get(value["owner"])
                item["valid"] = False
                if owner is not None:
                    try:
                        self.remember_room(value, rooms.verify(value, owner))
                    except wire.ProtocolError:
                        pass
                    else:
                        item["valid"] = True
                found[identifier] = item
            if not result["more"]:
                break
            if not result["items"]:
                raise wire.ProtocolError("Unexpected group directory page.")
        self.rooms = found
        self.emit_list()

    def remember_room(self, value, roster):
        identifier, epoch = value["id"], value["epoch"]
        current = hashlib.sha256(wire.canonical(value)).hexdigest()
        previous = self.room_epochs.get(identifier)
        if previous and (epoch < previous[0] or (epoch == previous[0] and current != previous[1])):
            raise wire.ProtocolError("The room membership was rolled back or replaced.")
        if (identifier, epoch) not in self.room_rosters:
            with self.store.db:
                self.store.db.execute("INSERT OR REPLACE INTO room_epochs VALUES (?,?,?)", (identifier, epoch, current))
                self.store.db.execute("INSERT OR IGNORE INTO signed_room_history VALUES (?,?,?)",
                                      (identifier, epoch, wire.canonical(value)))
            self.room_rosters[(identifier, epoch)] = roster
            self.room_epochs[identifier] = (epoch, current)

    def room_members(self, peer):
        item = self.rooms.get(peer)
        if not item or not item["valid"]:
            raise wire.ProtocolError("Verify the group owner’s identity first.")
        if item["frozen"]:
            raise wire.ProtocolError("A member left. The owner must update the member list before sending.")
        value = item["manifest"]
        if value["announcement"] and self.profile.get("role") != "admin":
            raise wire.ProtocolError("Only administrators can post announcements in this channel.")
        roster = {row["name"]: row["key"] for row in value["members"] if row["name"] != self.name}
        if not roster:
            raise wire.ProtocolError("Add another member to this conversation.")
        if any(self.trust(name) != "verified" or crypto.key_fingerprint(self.pins[name]) != fingerprint
               for name, fingerprint in roster.items()):
            raise wire.ProtocolError("Verify every current member’s identity before sending to the group.")
        return value, roster

    def decode_message(self, value):
        peer = value["recipient"] if value["sender"] == self.name else value["sender"]
        pinned = self.pins.get(peer)
        if pinned is None:
            return {"kind": "locked", "text": "Verify the sender’s identity to read this message."}
        if value["v"] == 2:
            roster = self.room_rosters.get((value["room"], value["epoch"]))
            if roster is None:
                return {"kind": "locked", "text": "The signed membership version for this message is unavailable."}
            if (roster.get(value["sender"]) != value["sender_key"] or
                    roster.get(value["recipient"]) != value["recipient_key"]):
                return {"kind": "rejected", "text": "The sender or recipient did not match the signed group membership."}
        try:
            text = crypto.open_message(value, self.name, peer, self.key, pinned)
            result = wire.parse(text)
            if result.get("kind") not in ("text", "file", "edit", "delete", "react", "read"):
                raise wire.ProtocolError("Unknown secure message type.")
            if result["kind"] in ("text", "edit") and not isinstance(result.get("text"), str):
                raise wire.ProtocolError("Invalid message content.")
            if result["kind"] == "file":
                attachments.filename(result.get("name"))
                attachments.file_size(result.get("size"))
                wire.message_id(result.get("transfer"))
                wire.decode(result.get("key"), 32)
                wire.fingerprint(result.get("sha256"))
            elif result["kind"] in ("edit", "delete", "react", "read"):
                wire.message_id(result.get("target"))
            return result
        except (wire.ProtocolError, crypto.CryptoError):
            return {"kind": "rejected", "text": "Message rejected by identity or integrity checks."}

    def emit_list(self):
        summaries = {}
        for row in self.store.db.execute("""SELECT h.peer,h.seq,h.envelope,p.last_read,p.cut,p.pinned,p.archived,p.muted,p.unread
            FROM history h JOIN (SELECT peer,max(seq) latest FROM history GROUP BY peer) newest
            ON h.peer=newest.peer AND h.seq=newest.latest LEFT JOIN preferences p ON p.peer=h.peer"""):
            item = wire.parse(row["envelope"].decode("ascii"))
            if row["seq"] <= (row["cut"] or 0):
                continue
            decoded = self.decode_message(item)
            cutoff = max(row["last_read"] or 0, row["cut"] or 0)
            unread = self.store.db.execute("SELECT count(*) FROM history WHERE peer=? AND seq>? AND json_extract(CAST(envelope AS TEXT),'$.sender')!=?",
                                           (row["peer"], cutoff, self.name)).fetchone()[0]
            kind = decoded["kind"]
            preview = decoded.get("text", decoded.get("name", "")) if kind in ("text", "edit", "file") else ""
            summaries[row["peer"]] = {"time": item["created"], "preview": preview[:90], "unread": max(unread, row["unread"] or 0)}
        preferences = {row["peer"]: dict(row) for row in self.store.db.execute("SELECT * FROM preferences")}
        items = [{**self.directory_profile.get(name, {}), "name": name, "kind": "direct", "online": value["online"],
                  "trust": self.trust(name), **preferences.get(name, {}), **summaries.get(name, {})}
                 for name, value in self.directory.items()]
        for identifier, room in self.rooms.items():
            value = room["manifest"]
            try:
                self.room_members(identifier)
                trust = "verified"
            except wire.ProtocolError:
                trust = "group_pending"
            items.append({**preferences.get(identifier, {}), **summaries.get(identifier, {}),
                          "name": identifier, "kind": value["kind"], "title": value["title"], "manifest": value,
                          "trust": trust, "frozen": room["frozen"], "valid": room["valid"], "created": room["created"]})
        self.emit("directory", items)

    async def sync(self, channel):
        updated = await super().sync(channel)
        if updated:
            if self.peer:
                self.mark_read(self.peer)
            self.emit_list()
        return updated

    def mark_read(self, peer):
        with self.store.db:
            self.store.db.execute("""INSERT INTO preferences(peer,last_read) VALUES (?,
                coalesce((SELECT max(seq) FROM history WHERE peer=?),0)) ON CONFLICT(peer) DO UPDATE
                SET last_read=excluded.last_read,unread=0""", (peer, peer))

    def emit_conversation(self):
        peer = self.peer
        if not peer:
            return
        pref = self.store.db.execute("SELECT cut FROM preferences WHERE peer=?", (peer,)).fetchone()
        cut = pref["cut"] if pref else 0
        rows, pending = self.store.conversation(peer, limit=self.history_limit + 1)
        seen, visible = set(), {}
        group_pending = self.store.db.execute("SELECT batch,failure FROM room_outbox WHERE room=?", (peer,)).fetchall()
        source = [(wire.parse(row["envelope"].decode("ascii")), "stored", None) for row in reversed(rows[:self.history_limit])
                  if row["seq"] > cut]
        source.extend((wire.parse(row["envelope"].decode("ascii")), "failed" if row["failure"] else "queued", row["failure"]) for row in pending)
        source.extend((wire.parse(row["batch"].decode("ascii"))["items"][0], "failed" if row["failure"] else "queued", row["failure"])
                      for row in group_pending)
        for value, status, failure in source:
            uid = value.get("event", value["id"])
            if uid in seen:
                continue
            seen.add(uid)
            decoded = self.decode_message(value)
            kind, sender = decoded["kind"], value["sender"]
            target = visible.get(decoded.get("target"))
            if kind in ("edit", "delete"):
                if target and target["sender"] == sender and target["kind"] == "text":
                    target["text"] = decoded.get("text", "Message deleted")
                    target["edited"] = kind == "edit"
                    if kind == "delete":
                        target["kind"] = "deleted"
                continue
            if kind == "react":
                if target and decoded.get("emoji") in ("👍", "❤️", "😊", "🎉", "✅"):
                    target["reactions"][sender] = decoded["emoji"]
                continue
            if kind == "read":
                if target and target["mine"] and sender != self.name:
                    target["status"] = "read"
                continue
            visible[uid] = {**decoded, "id": uid, "mine": sender == self.name, "sender": sender,
                            "created": value["created"], "status": status, "failure": failure, "reactions": {}}
        self.visible = visible
        self.emit("conversation", {"peer": peer, "messages": list(visible.values()), "older": len(rows) > self.history_limit})

    async def flush(self, channel):
        await super().flush(channel)
        pending = self.store.db.execute("SELECT id,batch FROM room_outbox WHERE failure IS NULL ORDER BY rowid").fetchall()
        for row in pending:
            value = wire.parse(row["batch"].decode("ascii"))
            try:
                await channel.request("room_post", envelopes=value["items"])
                await self.sync(channel)
                with self.store.db:
                    self.store.db.execute("DELETE FROM room_outbox WHERE id=?", (row["id"],))
            except RemoteError as exc:
                with self.store.db:
                    self.store.db.execute("UPDATE room_outbox SET failure=? WHERE id=?", (str(exc), row["id"]))
        if pending:
            self.emit_conversation()

    async def post(self, channel, peer, body, *, announce=False):
        text = wire.canonical(body).decode("ascii")
        if peer in self.rooms:
            value, members = self.room_members(peer)
            event = uuid4().hex
            routing = {"room": peer, "epoch": value["epoch"], "event": event}
            envelopes = [crypto.seal(text, self.name, name, self.key, self.pins[name], room=routing) for name in sorted(members)]
            with self.store.db:
                self.store.db.execute("INSERT INTO room_outbox(id,room,batch) VALUES (?,?,?)",
                                      (event, peer, wire.canonical({"items": envelopes})))
        else:
            if self.trust(peer) != "verified":
                raise wire.ProtocolError("Verify the recipient’s identity before sending.")
            self.store.enqueue(crypto.seal(text, self.name, peer, self.key, self.pins[peer]))
        if announce:
            self.emit("queued", peer)
        self.emit_conversation()
        await self.flush(channel)

    async def save_room(self, channel, draft):
        current = self.rooms.get(draft.get("id"), {}).get("manifest")
        members = {self.name: crypto.key_fingerprint(self.key)}
        for name in draft["members"]:
            if self.trust(name) != "verified":
                raise wire.ProtocolError("Verify each selected contact before creating the room.")
            members[name] = crypto.key_fingerprint(self.pins[name])
        value = {"id": current["id"] if current else uuid4().hex,
                 "owner": self.name, "epoch": current["epoch"] + 1 if current else 1,
                 **{field: draft[field] for field in ("title", "description", "kind", "department", "announcement")},
                 "members": [{"name": name, "key": fingerprint} for name, fingerprint in sorted(members.items())]}
        await channel.request("room_save", manifest=rooms.sign(value, self.key))
        await self.refresh_rooms(channel)
        self.emit("room_saved", value["id"])

    async def handle_command(self, channel, action, args):
        if action == "select":
            self.mark_read(args[0])
            await super().handle_command(channel, action, args)
            self.emit_list()
        elif action == "verify":
            await super().handle_command(channel, action, args)
            await self.refresh_rooms(channel)
            self.emit_conversation()
        elif action == "send":
            peer, text, *reply = args
            if not text.strip():
                raise wire.ProtocolError("Write a message first.")
            await self.post(channel, peer, {"kind": "text", "text": text, **(reply[0] if reply else {})}, announce=True)
        elif action == "room_save":
            await self.save_room(channel, args[0])
        elif action == "room_leave":
            await channel.request(action, room=args[0])
            await self.refresh_rooms(channel)
        elif action in ("edit", "delete", "react", "read"):
            peer, target, value = args
            message = self.visible.get(target) if self.visible and peer == self.peer else None
            if not message or (action in ("edit", "delete") and (not message["mine"] or message["kind"] != "text")):
                raise wire.ProtocolError("This message cannot be changed.")
            field = {"edit": "text", "react": "emoji"}.get(action)
            await self.post(channel, peer, {"kind": action, "target": target, **({field: value} if field else {})})
        elif action == "pref":
            peer, column, value = args
            if column not in ("pinned", "archived", "muted", "unread", "cut"):
                raise wire.ProtocolError("Unknown conversation preference.")
            if column in ("cut", "unread"):
                self.mark_read(peer)
            if column == "cut":
                value = self.store.cursor()
            with self.store.db:
                self.store.db.execute(f"INSERT INTO preferences(peer,{column}) VALUES (?,?) ON CONFLICT(peer) DO UPDATE SET {column}=excluded.{column}",
                                      (peer, int(value)))
            self.emit_list()
            self.emit_conversation()
        elif action in ("upload", "download"):
            job, *details = args
            task = asyncio.create_task(self.transfer(job, self.upload(channel, *details, job) if action == "upload"
                                                     else self.download(channel, *details, job)))
            self.transfers[job] = task
        elif action == "cancel_transfer":
            task = self.transfers.get(args[0])
            if task:
                task.cancel()
        else:
            await super().handle_command(channel, action, args)

    async def transfer(self, identifier, operation):
        try:
            await operation
        except asyncio.CancelledError:
            self.emit("transfer", {"id": identifier, "state": "cancelled"})
        except (wire.ProtocolError, crypto.CryptoError, RemoteError, OSError, TimeoutError) as exc:
            self.emit("transfer", {"id": identifier, "state": "failed", "error": str(exc)[:250]})
        except Exception:
            self.emit("transfer", {"id": identifier, "state": "failed", "error": "The transfer was interrupted. Try again."})
        finally:
            self.transfers.pop(identifier, None)

    async def upload(self, channel, peer, path, job):
        source = Path(path)
        name = attachments.filename(source.name)
        identifier = uuid4().hex
        key = get_random_bytes(32)
        recipients = list(self.room_members(peer)[1]) if peer in self.rooms else [peer]
        if any(self.trust(name) != "verified" for name in recipients):
            raise wire.ProtocolError("Verify the recipients before sharing a file.")
        with source.open("rb") as stream:
            size = attachments.file_size(os.fstat(stream.fileno()).st_size)
            await channel.request("file_begin", id=identifier, size=size, recipients=recipients)
            complete = False
            try:
                digest = hashlib.sha256()
                for index in range(attachments.count(size)):
                    plaintext = stream.read(attachments.CHUNK)
                    digest.update(plaintext)
                    chunk = attachments.seal_chunk(key, identifier, size, index, plaintext)
                    await channel.request("file_put", id=identifier, index=index, payload=wire.encode(chunk))
                    self.emit("transfer", {"id": job, "state": "active", "bytes": min(size, (index + 1) * attachments.CHUNK), "size": size})
                if stream.read(1):
                    raise wire.ProtocolError("The source file changed during upload.")
                if peer in self.rooms and set(recipients) != self.room_members(peer)[1].keys():
                    raise wire.ProtocolError("Group membership changed. Retry the upload.")
                await channel.request("file_finish", id=identifier)
                complete = True
                await self.post(channel, peer, {"kind": "file", "name": name, "transfer": identifier, "key": wire.encode(key),
                                                "size": size, "sha256": digest.hexdigest()})
            finally:
                if not complete and not channel.reader.done():
                    try:
                        await channel.request("file_cancel", id=identifier)
                    except Exception:
                        pass
        self.emit("transfer", {"id": job, "state": "done"})

    async def download(self, channel, data, destination, job):
        size, identifier = attachments.file_size(data["size"]), wire.message_id(data["transfer"])
        target = Path(destination)
        key = wire.decode(data["key"], 32)
        digest = hashlib.sha256()
        tmp = tempfile.NamedTemporaryFile(dir=target.parent, prefix=".secureconnect-", suffix=".partial", delete=False)
        try:
            with tmp:
                for index in range(attachments.count(size)):
                    result = await channel.request("file_get", id=identifier, index=index)
                    encrypted = wire.decode(result["payload"], attachments.chunk_length(size, index) + 16)
                    plaintext = attachments.open_chunk(key, identifier, size, index, encrypted)
                    digest.update(plaintext)
                    tmp.write(plaintext)
                    self.emit("transfer", {"id": job, "state": "active", "bytes": min(size, (index + 1) * attachments.CHUNK), "size": size})
                if digest.hexdigest() != wire.fingerprint(data["sha256"]):
                    raise wire.ProtocolError("The file failed its final integrity check.")
            os.replace(tmp.name, target)
        finally:
            Path(tmp.name).unlink(missing_ok=True)
        self.emit("transfer", {"id": job, "state": "done", "path": str(target)})
