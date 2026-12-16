"""Desktop session, WSS requests and encrypted history synchronization."""

import asyncio
import hmac
import ssl
from dataclasses import dataclass
from pathlib import Path

from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed, InvalidHandshake

from . import crypto, protocol as wire
from .storage import LocalStore
from .tls import client_tls, endpoint


class Denied(ValueError):
    pass


class RemoteError(ValueError):
    pass


@dataclass
class Login:
    url: str
    certificate: str
    name: str
    password: str
    vault: str
    register: bool = False


class Channel:
    def __init__(self, socket):
        self.socket = socket
        self.waiters = {}
        self.counter = 0
        self.events = set()
        self.changed = asyncio.Event()
        self.reader = asyncio.create_task(self.read())

    async def read(self):
        try:
            async for raw in self.socket:
                value = wire.parse(raw)
                kind = value.get("type")
                if kind == "changed":
                    wire.fields(value, ("type", "changes"))
                    changes = value["changes"]
                    if not isinstance(changes, list) or any(change not in ("directory", "messages", "rooms") for change in changes):
                        raise wire.ProtocolError("Invalid relay notification.")
                    self.events.update(changes)
                    self.changed.set()
                    continue
                if kind not in ("result", "error"):
                    raise wire.ProtocolError("Invalid relay response.")
                field = "result" if kind == "result" else "error"
                wire.fields(value, ("type", "rid", field))
                waiter = self.waiters.get(wire.cursor(value["rid"]))
                if waiter is not None and not waiter.done():
                    if kind == "error":
                        waiter.set_exception(RemoteError(str(value["error"])[:300]))
                    else:
                        waiter.set_result(value["result"])
        except ConnectionClosed:
            pass
        finally:
            for waiter in self.waiters.values():
                if not waiter.done():
                    waiter.set_exception(ConnectionError("The relay disconnected."))

    async def request(self, action, **data):
        if self.reader.done():
            await self.reader
            raise ConnectionError("The relay disconnected.")
        self.counter += 1
        rid = self.counter
        waiter = self.waiters[rid] = asyncio.get_running_loop().create_future()
        try:
            await self.socket.send(wire.canonical({"type": action, "rid": rid, **data}).decode("ascii"))
            return await asyncio.wait_for(waiter, 15)
        finally:
            self.waiters.pop(rid, None)
            if waiter.done() and not waiter.cancelled():
                waiter.exception()
            else:
                waiter.cancel()

    async def close(self):
        self.reader.cancel()
        await asyncio.gather(self.reader, return_exceptions=True)


async def authenticate(socket, name, password, key, register=False):
    async with asyncio.timeout(20):
        hello = wire.parse(await socket.recv())
        wire.fields(hello, ("type", "v", "challenge"))
        if hello["type"] != "hello" or type(hello["v"]) is not int or hello["v"] != wire.VERSION:
            raise wire.ProtocolError("The relay uses an incompatible protocol.")
        challenge = wire.decode(hello["challenge"], 32)
        action = "register" if register else "login"
        proof = crypto.sign_auth(action, name, challenge, key)
        request = {"type": action, "name": name, "password": password, "proof": wire.encode(proof)}
        if register:
            request["public_key"] = wire.encode(crypto.public_bytes(key))
        await socket.send(wire.canonical(request).decode("ascii"))
        reply = wire.parse(await socket.recv())
        if reply.get("type") == "denied":
            raise Denied(str(reply.get("error", "Authentication failed."))[:300])
        wire.fields(reply, ("type", "fingerprint"))
        if reply["type"] != "ready" or reply["fingerprint"] != crypto.key_fingerprint(key):
            raise wire.ProtocolError("The relay did not confirm your local identity.")


class DesktopSession:
    def __init__(self, login, data_dir, emit):
        self.login = login
        self.data_dir = Path(data_dir)
        self.emit = emit
        self.commands = asyncio.Queue(maxsize=32)
        self.directory = {}
        self.pins = {}
        self.peer = None
        self.history_limit = 50

    def submit(self, command, *args):
        try:
            self.commands.put_nowait((command, args))
        except asyncio.QueueFull:
            self.emit("error", "The client is busy. Try again shortly.")

    async def run(self):
        login = self.login
        self.name = wire.username(login.name)
        secret = wire.password(login.vault)
        wire.password(login.password)
        if hmac.compare_digest(secret, login.password.encode("utf-8")):
            raise Denied("Use different passphrases for the account and the local vault.")
        context, authority = client_tls(login.certificate)
        url = endpoint(login.url)
        self.store = LocalStore(self.data_dir / authority / f"{self.name}.sqlite3")
        try:
            binding = wire.canonical([authority, self.name])
            blob = self.store.vault()
            self.emit("state", {"state": "unlocking"})
            if blob is None:
                if not login.register:
                    raise Denied("No identity vault on this device. Use the original client profile or restore a backup.")
                key = await asyncio.to_thread(crypto.new_identity)
                encrypted = await asyncio.to_thread(crypto.lock_identity, key, secret, binding)
                blob = self.store.save_vault(encrypted)
                self.key = key if blob == encrypted else await asyncio.to_thread(crypto.unlock_identity, blob, secret, binding)
            else:
                self.key = await asyncio.to_thread(crypto.unlock_identity, blob, secret, binding)
            self.pins = {name: crypto.public_key(public) for name, public in self.store.contacts().items()}
            login.vault = ""
            del secret
            await self.reconnect(url, context, authority)
        finally:
            self.store.close()

    async def reconnect(self, url, context, authority):
        delay = 1
        was_online = False
        while True:
            self.emit("state", {"state": "reconnecting" if was_online else "connecting"})
            try:
                async with connect(url, ssl=context, proxy=None, compression=None, max_size=wire.FRAME_LIMIT,
                                   open_timeout=10, close_timeout=3, ping_interval=15, ping_timeout=15) as socket:
                    await self.authenticate_transport(socket)
                    was_online = True
                    delay = 1
                    tls = socket.transport.get_extra_info("ssl_object")
                    channel = Channel(socket)
                    try:
                        await self.refresh_directory(channel)
                        self.emit("state", {
                            "state": "online", "name": self.name, "fingerprint": crypto.key_fingerprint(self.key),
                            "authority": authority, "tls": tls.version(), "cipher": tls.cipher()[0], "url": url,
                        })
                        await self.on_connected(channel)
                        await self.sync(channel)
                        self.emit_conversation()
                        await self.flush(channel)
                        await self.serve_commands(channel)
                    finally:
                        await channel.close()
            except (ssl.SSLCertVerificationError, InvalidHandshake) as exc:
                raise Denied(f"WSS connection rejected: {exc}") from exc
            except (OSError, TimeoutError, ConnectionClosed) as exc:
                if not was_online:
                    raise Denied(f"Cannot reach the relay: {exc}") from exc
                self.emit("state", {"state": "reconnecting"})
                await asyncio.sleep(delay)
                delay = min(delay * 2, 20)

    async def authenticate_transport(self, socket):
        await authenticate(socket, self.name, self.login.password, self.key, self.login.register)
        self.login.register = False

    async def on_connected(self, channel):
        pass

    async def on_changes(self, channel, events):
        pass

    async def serve_commands(self, channel):
        command = asyncio.create_task(self.commands.get())
        changed = asyncio.create_task(channel.changed.wait())
        try:
            while True:
                done, _ = await asyncio.wait((command, changed, channel.reader), return_when=asyncio.FIRST_COMPLETED)
                if changed in done:
                    events = channel.events.copy()
                    channel.events.clear()
                    channel.changed.clear()
                    changed = asyncio.create_task(channel.changed.wait())
                    if "directory" in events:
                        await self.refresh_directory(channel)
                    await self.on_changes(channel, events)
                    if "messages" in events and await self.sync(channel):
                        self.emit_conversation()
                if command in done:
                    action, args = command.result()
                    command = asyncio.create_task(self.commands.get())
                    try:
                        await self.handle_command(channel, action, args)
                    except (wire.ProtocolError, crypto.CryptoError, RemoteError) as exc:
                        self.emit("error", str(exc))
                if channel.reader in done:
                    await channel.reader
                    raise ConnectionError("The relay disconnected.")
        finally:
            if command.done() and not command.cancelled():
                action, args = command.result()
                self.submit(action, *args)
            command.cancel()
            changed.cancel()
            await asyncio.gather(command, changed, return_exceptions=True)

    async def handle_command(self, channel, action, args):
        if action == "select":
            self.peer = args[0]
            self.history_limit = 50
            self.emit_conversation()
        elif action == "older" and self.peer == args[0]:
            self.history_limit += 50
            self.emit_conversation()
        elif action == "verify":
            name, expected = args
            current = self.directory.get(name)
            wire.fingerprint(expected)
            if not current or not hmac.compare_digest(current["fingerprint"], expected):
                raise wire.ProtocolError("The fingerprint does not match the current directory key.")
            self.store.pin(name, crypto.public_bytes(current["key"]))
            self.pins[name] = current["key"]
            self.emit_directory()
            self.emit_conversation()
        elif action == "send":
            name, text = args
            if self.trust(name) != "verified":
                raise wire.ProtocolError("Verify the recipient’s current identity before sending.")
            message = crypto.seal(text, self.name, name, self.key, self.pins[name])
            self.store.enqueue(message)
            self.emit("queued", name)
            self.emit_conversation()
            await self.flush(channel)

    def trust(self, name):
        current, pinned = self.directory.get(name), self.pins.get(name)
        if pinned is None:
            return "unverified"
        if current is None or crypto.public_bytes(pinned) != crypto.public_bytes(current["key"]):
            return "changed"
        return "verified"

    def emit_directory(self):
        self.emit("directory", [{"name": name, "online": entry["online"], "trust": self.trust(name)}
                                for name, entry in sorted(self.directory.items())])

    async def refresh_directory(self, channel):
        directory = {}
        after = ""
        while True:
            result = await channel.request("directory", after=after)
            wire.fields(result, ("users", "more"))
            users = result["users"]
            more = result["more"]
            if not isinstance(users, list) or len(users) > wire.DIRECTORY_PAGE or type(more) is not bool or (more and not users):
                raise wire.ProtocolError("Invalid directory page.")
            for entry in users:
                wire.fields(entry, ("name", "public_key", "online"))
                name = wire.username(entry["name"])
                if not after < name or name == self.name or type(entry["online"]) is not bool:
                    raise wire.ProtocolError("Invalid directory entry.")
                key = crypto.public_key(wire.decode(entry["public_key"], 1, 512))
                directory[name] = {"key": key, "fingerprint": crypto.key_fingerprint(key), "online": entry["online"]}
                after = name
            if not more:
                break
        self.directory = directory
        self.emit_directory()

    async def sync(self, channel):
        updated = False
        while True:
            last = self.store.cursor()
            result = await channel.request("sync", after=last)
            wire.fields(result, ("items", "more"))
            items, more = result["items"], result["more"]
            if not isinstance(items, list) or len(items) > wire.PAGE_SIZE or type(more) is not bool or (more and not items):
                raise wire.ProtocolError("Invalid message history page.")
            page = []
            for item in items:
                wire.fields(item, ("seq", "envelope"))
                seq = wire.cursor(item["seq"])
                value = wire.envelope(item["envelope"])
                if seq <= last or self.name not in (value["sender"], value["recipient"]):
                    raise wire.ProtocolError("Invalid message history entry.")
                page.append((seq, value))
                last = seq
            if page:
                self.store.save_page(page, self.name, last)
                updated = True
            if not more:
                return updated

    async def flush(self, channel):
        pending = self.store.pending()
        if not pending:
            return
        for row in pending:
            value = wire.parse(row["envelope"].decode("ascii"))
            try:
                if self.trust(value["recipient"]) != "verified":
                    raise RemoteError("The recipient’s verified key is unavailable.")
                result = await channel.request("send", envelope=value)
                wire.fields(result, ("seq",))
                if not wire.cursor(result["seq"]):
                    raise wire.ProtocolError("Invalid message acknowledgement.")
            except RemoteError as exc:
                self.store.fail(value["id"], str(exc))
        await self.sync(channel)
        self.emit_conversation()

    def emit_conversation(self):
        peer = self.peer
        if not peer:
            return
        pinned = self.pins.get(peer)
        if pinned is None:
            self.emit("conversation", {"peer": peer, "messages": [], "older": False})
            return
        rows, outbox = self.store.conversation(peer, limit=self.history_limit + 1)
        messages = []
        for row in [*reversed(rows[:self.history_limit]), *outbox]:
            value = wire.parse(row["envelope"].decode("ascii"))
            failure = row["failure"] if "failure" in row.keys() else None
            status = ("failed" if failure else "queued") if "failure" in row.keys() else "stored"
            try:
                text = crypto.open_message(value, self.name, peer, self.key, pinned)
            except (wire.ProtocolError, crypto.CryptoError):
                text, status = "Message rejected by identity or integrity checks.", "rejected"
            messages.append({"id": value["id"], "text": text, "mine": value["sender"] == self.name,
                             "created": value["created"], "status": status, "failure": failure})
        self.emit("conversation", {"peer": peer, "messages": messages, "older": len(rows) > self.history_limit})
