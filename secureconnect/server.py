"""Authenticated WSS relay. This process stores and routes signed ciphertext."""

import argparse
import asyncio
import hmac
import logging
import secrets
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path

from websockets.asyncio.server import serve
from websockets.exceptions import ConnectionClosed

from . import crypto, protocol as wire
from .storage import RelayStore
from .tls import provision, server_tls

LOG = logging.getLogger("secureconnect.server")


@dataclass(eq=False)
class Session:
    name: str
    socket: object = field(repr=False)
    token: str = field(default="", repr=False)
    changed: asyncio.Event = field(default_factory=asyncio.Event)
    notices: set = field(default_factory=set)

    def notify(self, kind):
        self.notices.add(kind)
        self.changed.set()


class Relay:
    def __init__(self, store, accounts=None):
        self.store = store
        self.accounts = accounts
        self.sessions = {}
        self.auth_slots = asyncio.Semaphore(2)
        self.auth_rate = OrderedDict()
        self.dummy_salt = secrets.token_bytes(16)
        self.dummy_verifier = secrets.token_bytes(64)
        if accounts:
            from .attachments import Attachments
            from .rooms import Rooms

            self.attachments = Attachments(store.db)
            self.rooms = Rooms(store, accounts)

    def allow_auth(self, ip):
        now = time.monotonic()
        tokens, previous = self.auth_rate.pop(ip, (12.0, now))
        tokens = min(12.0, tokens + (now - previous) / 5)
        self.auth_rate[ip] = (max(0, tokens - 1), now)
        if len(self.auth_rate) > 4096:
            self.auth_rate.popitem(last=False)
        return tokens >= 1

    async def serve(self, host, port, tls):
        return await serve(self.handle, host, port, ssl=tls, ssl_handshake_timeout=10,
                           origins=[None], compression=None, max_size=wire.FRAME_LIMIT,
                           max_queue=8, ping_interval=15, ping_timeout=15, close_timeout=3)

    async def send(self, socket, value):
        await socket.send(wire.canonical(value).decode("ascii"))

    def authorize_request(self, session):
        """Optional policy for authenticated commands on the relay."""

    async def revoke(self, name, token=None, token_digest=None):
        if token_digest is not None:
            from .accounts import digest

        sessions = [session for session in self.sessions.get(name, ()) if
                    (token is None or secrets.compare_digest(session.token, token)) and
                    (token_digest is None or secrets.compare_digest(digest(session.token), token_digest))]
        if sessions:
            await asyncio.gather(*(session.socket.close(1008, "Session signed out") for session in sessions),
                                 return_exceptions=True)

    async def authenticate(self, request, challenge, ip):
        fields = ("type", "name", "password", "proof")
        action = request.get("type")
        if action not in ("register", "login"):
            raise wire.ProtocolError("Authenticate before using the relay.")
        wire.fields(request, (*fields, "public_key") if action == "register" else fields)
        if not self.allow_auth(ip):
            raise wire.ProtocolError("Too many authentication attempts. Wait and try again.")
        name = wire.username(request["name"])
        password = wire.password(request["password"])
        proof = wire.decode(request["proof"], wire.RSA_BYTES)
        if action == "register":
            public = wire.decode(request["public_key"], 1, 512)
            key = crypto.public_key(public)
            crypto.verify_auth(action, name, challenge, key, proof)
            salt = secrets.token_bytes(16)
            async with self.auth_slots:
                verifier = await asyncio.to_thread(crypto.password_hash, password, salt)
            if not self.store.register(name, salt, verifier, public):
                raise wire.ProtocolError("That username is already registered. Try signing in.")
            return name, key

        user = self.store.user(name)
        salt = user["salt"] if user else self.dummy_salt
        expected = user["verifier"] if user else self.dummy_verifier
        async with self.auth_slots:
            verifier = await asyncio.to_thread(crypto.password_hash, password, salt)
        if not hmac.compare_digest(expected, verifier) or user is None:
            raise wire.ProtocolError("Account credentials or identity are incorrect.")
        key = crypto.public_key(user["public_key"])
        try:
            crypto.verify_auth(action, name, challenge, key, proof)
        except crypto.CryptoError as exc:
            raise wire.ProtocolError("Account credentials or identity are incorrect.") from exc
        return name, key

    def announce_directory(self):
        for sessions in self.sessions.values():
            for session in sessions:
                session.notify("directory")

    def announce(self, accounts, kind):
        for name in accounts:
            for session in self.sessions.get(name, ()):
                session.notify(kind)

    async def notify(self, socket, session):
        while True:
            if self.accounts:
                if not self.accounts.token(session.token, "session"):
                    await socket.close(1008, "Session expired")
                    return
                try:
                    await asyncio.wait_for(session.changed.wait(), timeout=10)
                except TimeoutError:
                    continue
            else:
                await session.changed.wait()
            changes = sorted(session.notices)
            session.notices.clear()
            session.changed.clear()
            await self.send(socket, {"type": "changed", "changes": changes})

    def dispatch(self, request, name, key):
        action = request.get("type")
        if self.accounts and action in {"file_begin", "file_put", "file_get", "file_finish", "file_cancel"}:
            return self.attachments.handle(action, request, name, self.accounts.active)
        if self.accounts and action == "rooms":
            return self.rooms.list(name, request.get("after", ""))
        if self.accounts and action == "room_save":
            self.announce(self.rooms.save(request.get("manifest"), name, key), "rooms")
            return {"ok": True}
        if self.accounts and action == "room_leave":
            self.announce(self.rooms.leave(request.get("room"), name), "rooms")
            return {"ok": True}
        if self.accounts and action == "room_post":
            self.announce(self.rooms.post(request.get("envelopes"), name, key), "messages")
            return {"ok": True}
        if action == "directory":
            wire.fields(request, ("type", "rid", "after"))
            after = request["after"]
            if after != "":
                wire.username(after)
            if self.accounts:
                rows = self.store.db.execute("""SELECT name, public_key FROM users JOIN accounts USING(name)
                    WHERE name!=? AND name>? AND verified=1 AND approved=1 AND disabled=0 ORDER BY name LIMIT ?""",
                    (name, after, wire.DIRECTORY_PAGE + 1)).fetchall()
            else:
                rows = self.store.directory(name, after)
            return {"users": [{"name": row["name"], "public_key": wire.encode(row["public_key"]),
                               "online": row["name"] in self.sessions} for row in rows[:wire.DIRECTORY_PAGE]],
                    "more": len(rows) > wire.DIRECTORY_PAGE}
        if action == "sync":
            wire.fields(request, ("type", "rid", "after"))
            rows = self.store.history(name, wire.cursor(request["after"]))
            return {"items": [{"seq": row["seq"], "envelope": wire.parse(row["envelope"].decode("ascii"))}
                              for row in rows[:wire.PAGE_SIZE]], "more": len(rows) > wire.PAGE_SIZE}
        if action == "send":
            wire.fields(request, ("type", "rid", "envelope"))
            value = wire.envelope(request["envelope"])
            if value["sender"] != name or value["v"] != wire.VERSION:
                raise wire.ProtocolError("Sender does not match the authenticated account.")
            recipient = self.store.user(value["recipient"])
            if recipient is None or (self.accounts and not self.accounts.active(value["recipient"])):
                raise wire.ProtocolError("The recipient account does not exist.")
            crypto.verify_envelope(value, key, crypto.public_key(recipient["public_key"]))
            seq, inserted = self.store.append(value)
            if inserted:
                for account in (name, value["recipient"]):
                    for session in self.sessions.get(account, ()):
                        session.notify("messages")
            return {"seq": seq}
        raise wire.ProtocolError("Unknown request type.")

    async def handle(self, socket):
        session = notifier = None
        try:
            if socket.request.path != "/":
                await socket.close(code=1008, reason="Invalid endpoint")
                return
            ip = socket.remote_address[0]
            challenge = secrets.token_bytes(32)
            await self.send(socket, {"type": "hello", "v": wire.VERSION, "challenge": wire.encode(challenge)})
            try:
                extra = {}
                async with asyncio.timeout(20):
                    request = wire.parse(await socket.recv())
                    if self.accounts:
                        wire.fields(request, ("type", "credential", "token", "proof"))
                        if request["type"] != "enterprise" or not self.allow_auth(ip):
                            raise wire.ProtocolError("Please sign in through the enterprise client.")
                        proof = wire.decode(request["proof"], wire.RSA_BYTES)
                        name, key, token, profile = self.accounts.authenticate_relay(
                            request["token"], request["credential"], challenge, proof)
                        extra = {"session": token, "profile": profile}
                    else:
                        name, key = await self.authenticate(request, challenge, ip)
            except ValueError as exc:
                await self.send(socket, {"type": "denied", "error": str(exc)})
                await socket.close(code=1008, reason="Authentication failed")
                return

            session = Session(name, socket, extra.get("session", ""))
            self.sessions.setdefault(name, set()).add(session)
            self.announce_directory()
            await self.send(socket, {"type": "ready", "fingerprint": crypto.key_fingerprint(key), **extra})
            notifier = asyncio.create_task(self.notify(socket, session))
            async for raw in socket:
                if self.accounts and not self.accounts.token(session.token, "session"):
                    await socket.close(1008, "Session expired")
                    break
                try:
                    request = wire.parse(raw)
                    rid = wire.cursor(request.get("rid"))
                except wire.ProtocolError:
                    await socket.close(code=1008, reason="Invalid request")
                    break
                try:
                    self.authorize_request(session)
                    result = self.dispatch(request, name, key)
                    response = {"type": "result", "rid": rid, "result": result}
                except ValueError as exc:
                    response = {"type": "error", "rid": rid, "error": str(exc)}
                await self.send(socket, response)
        except (ConnectionClosed, ConnectionError, TimeoutError):
            pass
        finally:
            if session:
                self.sessions[session.name].remove(session)
                if not self.sessions[session.name]:
                    del self.sessions[session.name]
                    if self.accounts:
                        with self.accounts.db:
                            self.accounts.db.execute("UPDATE accounts SET last_seen=? WHERE name=?",
                                                     (int(time.time()), session.name))
                    self.announce_directory()
            if notifier:
                notifier.cancel()
                await asyncio.gather(notifier, return_exceptions=True)


async def run_server(args):
    tls = server_tls(args.tls_dir / "server.pem", args.tls_dir / "server-key.pem")
    store = RelayStore(args.db)
    try:
        async with await Relay(store).serve(args.host, args.port, tls):
            LOG.info("SecureConnect relay listening on %s:%d", args.host, args.port)
            await asyncio.Future()
    finally:
        store.close()


async def run_enterprise(args):
    from aiohttp import web

    from .accounts import Accounts
    from .enterprise_api import EnterpriseAPI, SMTPDelivery
    from .enterprise_config import MailSettings

    tls = server_tls(args.tls_dir / "server.pem", args.tls_dir / "server-key.pem")
    store = RelayStore(args.db)
    try:
        relay = Relay(store, Accounts(store.db))
        rate_limiter = Relay(store)  # Keep HTTP attempts and WSS reconnect attempts in separate buckets.
        api = EnterpriseAPI(relay.accounts, SMTPDelivery(MailSettings.load()), rate_limiter.allow_auth,
                            lambda name: name in relay.sessions, relay.revoke, relay.announce_directory)
        tls_api = server_tls(args.https_cert, args.https_key) if args.https_cert else tls
        runner = web.AppRunner(api.application(), access_log=None)
        await runner.setup()
        try:
            await web.TCPSite(runner, args.host, args.https_port, ssl_context=tls_api).start()
            async with await relay.serve(args.host, args.port, tls):
                LOG.info("SecureConnect Enterprise is listening on WSS %d and HTTPS %d", args.port, args.https_port)
                await asyncio.Future()
        finally:
            await runner.cleanup()
    finally:
        store.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description="SecureConnect encrypted messaging relay")
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init", help="Create a private CA and server certificate")
    init.add_argument("--tls-dir", type=Path, default=Path("server-data/tls"))
    init.add_argument("--host", action="append", default=[], help="Additional DNS name or IP clients will use")
    run = commands.add_parser("run", help="Start the WSS relay")
    run.add_argument("--host", default="0.0.0.0")
    run.add_argument("--port", default=8765, type=int)
    run.add_argument("--tls-dir", type=Path, default=Path("server-data/tls"))
    run.add_argument("--db", type=Path, default=Path("server-data/relay.sqlite3"))
    enterprise = commands.add_parser("enterprise", help="Start Enterprise WSS and HTTPS services")
    enterprise.add_argument("--host", default="0.0.0.0")
    enterprise.add_argument("--port", default=8865, type=int)
    enterprise.add_argument("--https-port", default=8443, type=int)
    enterprise.add_argument("--https-cert", type=Path)
    enterprise.add_argument("--https-key", type=Path)
    enterprise.add_argument("--tls-dir", type=Path, default=Path("server-data/tls"))
    enterprise.add_argument("--db", type=Path, default=Path("server-data/enterprise.sqlite3"))
    bootstrap = commands.add_parser("admin-invite", help="Create the first administrator’s one-time invitation")
    bootstrap.add_argument("email")
    bootstrap.add_argument("--db", type=Path, default=Path("server-data/enterprise.sqlite3"))
    approve = commands.add_parser("approve", help="Approve an employee from the relay operator’s console")
    approve.add_argument("email")
    privilege = approve.add_mutually_exclusive_group()
    privilege.add_argument("--administrator", action="store_true", help="Bootstrap the first administrator")
    privilege.add_argument("--super-admin", action="store_true", help="Bootstrap the first verified web Super Admin")
    approve.add_argument("--db", type=Path)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        if args.command == "init":
            print(f"Distribute only this public certificate to clients: {provision(args.tls_dir, args.host)}")
        elif args.command == "admin-invite":
            from .accounts import Accounts, email

            store = RelayStore(args.db)
            try:
                if store.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='browser_identities'").fetchone():
                    raise ValueError("Use approve --super-admin to bootstrap an administrator in the web application.")
                print(Accounts(store.db).invite(email(args.email), bootstrap=True))
            finally:
                store.close()
        elif args.command == "approve":
            from .accounts import Accounts, email

            path = args.db or Path("server-data/web.sqlite3" if args.super_admin else "server-data/enterprise.sqlite3")
            if args.super_admin and not path.is_file():
                raise ValueError("Register and verify your account in the web application before bootstrap.")
            store = RelayStore(path)
            try:
                if args.super_admin:
                    from .admin_security import bootstrap_super_admin
                    from .web_app import WebAccounts

                    bootstrap_super_admin(WebAccounts(store.db), email(args.email))
                    print("Super Admin activated. Sign in again and enter the code sent to your email.")
                else:
                    if store.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='browser_identities'").fetchone() and args.administrator:
                        raise ValueError("Use --super-admin for web bootstrap, then manage roles from the dashboard.")
                    Accounts(store.db).approve_local(email(args.email), args.administrator)
                    print("Company membership approved. Email verification is still required before sign-in.")
            finally:
                store.close()
        elif args.command == "enterprise":
            if bool(args.https_cert) != bool(args.https_key):
                raise ValueError("Use --https-cert and --https-key together.")
            asyncio.run(run_enterprise(args))
        else:
            asyncio.run(run_server(args))
    except KeyboardInterrupt:
        pass
    except (OSError, ValueError) as exc:
        parser.exit(1, f"SecureConnect: {exc}\n")


if __name__ == "__main__":
    main()
