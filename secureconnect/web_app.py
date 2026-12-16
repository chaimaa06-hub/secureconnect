"""Same-origin FastAPI application for SecureConnect's browser client."""

import argparse
import asyncio
import http.client
import ipaddress
import logging
import mimetypes
import os
import smtplib
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qsl, urlsplit

import uvicorn
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.responses import FileResponse, JSONResponse, Response

from . import crypto, protocol as wire
from .accounts import AccountError, Accounts, HASHER, MAIL_INTERVAL, SESSION_TTL, account_state, clean, digest, email, strong_password, verify_password
from .admin_security import ADMIN_EMAIL_INTERVAL, ADMIN_EMAIL_TTL, ADMIN_PENDING_TTL, AdminMFA, migrate
from .enterprise_api import EnterpriseAPI, SMTPDelivery, avatar, page
from .enterprise_config import MailSettings
from .rooms import Rooms
from .server import Relay
from .storage import RelayStore
from .tls import server_tls
from .web_admin import MEMBER_ACTIONS, WebAdministration

STATIC = Path(__file__).resolve().parent.parent / "web" / "dist"
LOG = logging.getLogger(__name__)
POST_ROUTES = {
    "register": "register", "enrollment": "enrollment", "resend": "resend", "change-email": "change_email",
    "login": "login", "forgot": "forgot", "profile": "update_profile", "password": "change_password", "logout": "logout",
    "devices/revoke": "revoke_device", "admin/action": "admin_action",
    "lab/scenario": "lab_scenario", "lab/benchmark": "lab_benchmark",
    "mfa/send-code": "send_mfa_code", "mfa/verify": "verify_mfa", "verify-code": "verify_code",
    "recover-browser": "recover_browser",
}
GET_ROUTES = {key: key for key in ("departments", "profile", "directory", "devices", "admin")}
GET_ROUTES["admin/summary"] = "admin_summary"
GET_ROUTES["lab/benchmark"] = "lab_benchmark_status"
CLIENT_ROUTES = frozenset({"", "login", "register", "check-email", "forgot-password", "recover-browser", "chat", "contacts", "groups", "departments",
                           "files", "notifications", "profile", "settings", "admin", "security-lab", "crypto-analytics"})
BROWSER_RECOVERY = "browser-recovery"
BROWSER_RECOVERY_DONE = "browser-recovery-complete"
BROWSER_RECOVERY_TTL = 30 * 60
CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
       "media-src 'self' blob:; connect-src 'self'; object-src 'none'; frame-src 'none'; frame-ancestors 'none'; "
       "form-action 'self'; base-uri 'none'")


class WebAccounts(Accounts):
    def __init__(self, db):
        super().__init__(db)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS browser_identities(
                name TEXT PRIMARY KEY REFERENCES accounts(name), signing BLOB NOT NULL UNIQUE);
            CREATE TABLE IF NOT EXISTS web_schema(version INTEGER PRIMARY KEY);
            INSERT OR IGNORE INTO web_schema VALUES(1);
            CREATE TABLE IF NOT EXISTS signed_room_versions(
                id TEXT NOT NULL, epoch INTEGER NOT NULL, manifest BLOB NOT NULL, PRIMARY KEY(id,epoch));
        """)
        migrate(self.db)
        self.mfa = AdminMFA(self)

    def by_name(self, name):
        return self.db.execute("""SELECT accounts.*, users.public_key, d.status AS disposition FROM accounts
            JOIN users USING(name) LEFT JOIN account_dispositions d USING(name) WHERE name=?""", (name,)).fetchone()

    def by_email(self, address):
        return self.db.execute("""SELECT accounts.*, d.status AS disposition FROM accounts
            LEFT JOIN account_dispositions d USING(name) WHERE email=?""", (address,)).fetchone()

    def role(self, row):
        if row["role"] == "admin" and self.db.execute("SELECT 1 FROM super_admins WHERE name=?", (row["name"],)).fetchone():
            return "super_admin"
        return row["role"]

    def profile(self, row):
        return {**super().profile(row), "role": self.role(row), "verified": bool(row["verified"]), "created": row["created"]}

    def invite_only(self):
        value = self.db.execute("SELECT enabled FROM admin_policies WHERE name='invite_only'").fetchone()
        return bool(value and value[0])

    def require(self, raw, kind="session", admin=False, *, allow_mfa=False):
        row = super().require(raw, kind, admin)
        if kind == "session" and row["role"] == "admin" and not allow_mfa and not self.mfa.passed(raw):
            raise AccountError("Complete administrator two-factor authentication first.", 403)
        return row

    def signing_public(self, name):
        row = self.db.execute("SELECT signing FROM browser_identities WHERE name=?", (name,)).fetchone()
        if row is None:
            raise wire.ProtocolError("This account has no browser signing identity.")
        return row["signing"]

    def signing_key(self, name):
        return crypto.public_key(self.signing_public(name))

    def authenticate_relay(self, token, kind, challenge, proof):
        if kind not in ("ticket", "session"):
            raise AccountError("Invalid session credential.", 401)
        with self.db:
            row = self.require(token, kind, allow_mfa=True)
            name = row["name"]
            key = crypto.public_key(row["public_key"])
            crypto.verify_auth("enterprise", name, challenge, self.signing_key(name), proof)
            if kind == "ticket":
                self.db.execute("DELETE FROM account_tokens WHERE digest=?", (digest(token),))
                token = self.issue(name, "session", ADMIN_PENDING_TTL if row["role"] == "admin" else SESSION_TTL)
                if row["role"] == "admin":
                    self.mfa.initialize(token)
            pending = row["role"] == "admin" and not self.mfa.passed(token)
            if not pending:
                self.log("browser_connected", name)
            return name, key, token, {**self.profile(row), "mfa_pending": pending}


class BrowserRelay(Relay):
    def __init__(self, store, accounts):
        super().__init__(store, accounts)
        self.rooms = Rooms(store, accounts, accounts.signing_key)
        with self.store.db:
            self.store.db.execute("INSERT OR IGNORE INTO signed_room_versions SELECT id,epoch,manifest FROM rooms")
        self.typing_at = {}

    def authorize_request(self, session):
        self.accounts.require(session.token)

    def online(self, name):
        for session in self.sessions.get(name, ()):
            try:
                self.authorize_request(session)
                return True
            except AccountError:
                continue
        return False

    def check_company_roster(self, roster):
        if roster.get("title", "").casefold() != "company announcements":
            return
        if roster["kind"] != "channel" or roster["department"] or not roster["announcement"]:
            raise wire.ProtocolError("Company Announcements must be an organization-wide administrator-only channel.")
        active = {row[0] for row in self.store.db.execute(
            "SELECT name FROM accounts WHERE approved=1 AND verified=1 AND disabled=0")}
        if {member["name"] for member in roster["members"]} != active:
            raise wire.ProtocolError("Update the Company Announcements membership to include all active accounts.")

    def dispatch(self, request, name, key):
        action = request.get("type")
        if action == "integrity_alert":
            wire.fields(request, ("type", "rid", "reason"))
            reason = request["reason"]
            if reason not in ("message_integrity", "file_integrity", "public_key_changed"):
                raise wire.ProtocolError("Unknown integrity report.")
            db = self.store.db
            with db:
                if not db.execute("""SELECT 1 FROM security_events WHERE event='client_integrity_alert' AND actor=?
                    AND subject=? AND created>?""", (name, reason, int(time.time()) - 60)).fetchone():
                    self.accounts.log("client_integrity_alert", name, reason)
            return {"ok": True}
        if action in ("room_save", "room_post"):
            if action == "room_save":
                manifest = request.get("manifest")
                room_id = manifest.get("id") if isinstance(manifest, dict) else None
            else:
                envelopes = request.get("envelopes")
                room_id = envelopes[0].get("room") if isinstance(envelopes, list) and envelopes and isinstance(envelopes[0], dict) else None
            if isinstance(room_id, str) and self.store.db.execute("SELECT 1 FROM archived_rooms WHERE id=?", (room_id,)).fetchone():
                raise AccountError("This group or channel is archived.", 403)
            if action == "room_save" and isinstance(manifest, dict) and isinstance(manifest.get("title"), str):
                from .rooms import manifest as validate_manifest

                validate_manifest(manifest)
                self.check_company_roster(manifest)
            elif action == "room_post" and isinstance(room_id, str):
                stored = self.store.db.execute("SELECT manifest FROM rooms WHERE id=?", (room_id,)).fetchone()
                if stored:
                    self.check_company_roster(wire.parse(stored["manifest"].decode("ascii")))
        if action == "rooms":
            result = super().dispatch(request, name, key)
            for room in result["items"]:
                if self.store.db.execute("SELECT 1 FROM archived_rooms WHERE id=?", (room["manifest"]["id"],)).fetchone():
                    room["frozen"] = True
            return result
        if action == "directory":
            result = super().dispatch(request, name, key)
            for item in result["users"]:
                item["signing_key"] = wire.encode(self.accounts.signing_public(item["name"]))
                item["online"] = self.online(item["name"])
            return result
        if action == "send":
            wire.fields(request, ("type", "rid", "envelope"))
            value = wire.envelope(request["envelope"])
            if value["sender"] != name or value["v"] != wire.VERSION:
                raise wire.ProtocolError("Sender does not match the authenticated account.")
            peer = self.accounts.by_name(value["recipient"])
            if peer is None or not peer["verified"] or not peer["approved"] or peer["disabled"]:
                raise wire.ProtocolError("The recipient account is unavailable.")
            crypto.verify_envelope(value, key, crypto.public_key(peer["public_key"]), signing_key=self.accounts.signing_key(name))
            seq, inserted = self.store.append(value)
            if inserted:
                self.announce((name, peer["name"]), "messages")
            return {"seq": seq}
        if action == "room_save":
            result = super().dispatch(request, name, key)
            roster = request["manifest"]
            with self.store.db:
                self.store.db.execute("INSERT OR IGNORE INTO signed_room_versions VALUES(?,?,?)",
                                      (roster["id"], roster["epoch"], wire.canonical(roster)))
            return result
        if action == "room_version":
            row = self.store.db.execute("SELECT manifest FROM signed_room_versions WHERE id=? AND epoch=?",
                                        (wire.message_id(request.get("room")), wire.cursor(request.get("epoch")))).fetchone()
            if row is None:
                raise wire.ProtocolError("That group membership version is unavailable.")
            roster = wire.parse(row["manifest"].decode("ascii"))
            if not any(member["name"] == name for member in roster["members"]):
                raise wire.ProtocolError("That group membership version is unavailable.")
            return {"manifest": roster}
        if action == "typing":
            target = wire.username(request.get("peer"))
            now = time.monotonic()
            if now - self.typing_at.get(name, 0) >= 2.5:
                self.typing_at[name] = now
                if len(self.typing_at) > 2048:
                    self.typing_at = {key: value for key, value in self.typing_at.items() if now - value < 15}
                for session in tuple(self.sessions.get(target, ())):
                    asyncio.create_task(self.send_typing(session.socket, name))
            return {"ok": True}
        return super().dispatch(request, name, key)

    async def send_typing(self, socket, name):
        try:
            await self.send(socket, {"type": "typing", "peer": name})
        except ConnectionError:
            pass


@dataclass
class BenchmarkRun:
    sizes: tuple[int, ...]
    repetitions: int
    task: asyncio.Task[list[dict] | None]

    def status(self):
        if not self.task.done():
            return {"state": "running", "sizes": self.sizes, "repetitions": self.repetitions}
        results = self.task.result()
        return {"state": "complete", "results": results} if results is not None else {"state": "failed"}


async def measure_benchmark(sizes, repetitions):
    from .security_lab import benchmark

    try:
        return await asyncio.to_thread(benchmark, sizes, repetitions)
    except Exception:
        LOG.exception("Crypto benchmark failed.")
        return None


class BrowserAPI(WebAdministration, EnterpriseAPI):
    lab_scenario_slots: asyncio.Semaphore
    lab_benchmarks: dict[str, BenchmarkRun]

    async def recover_browser(self, request):
        self.limit(request, "browser-recovery")
        data = await self.payload(request)
        wire.fields(data, ("ticket", "grant", "public_key", "signing_key", "proof"))
        accounts = self.accounts
        db = accounts.db
        grant_digest = digest(data["grant"])
        with db:
            db.execute("BEGIN IMMEDIATE")
            row = accounts.require(data["ticket"], "ticket", admin=True, allow_mfa=True)
            name = row["name"]
            grant = db.execute("""SELECT kind FROM account_tokens
                WHERE digest=? AND name=? AND kind IN (?,?) AND expires>?""",
                (grant_digest, name, BROWSER_RECOVERY, BROWSER_RECOVERY_DONE, int(time.time()))).fetchone()
            if grant is None or accounts.role(row) != "super_admin":
                raise AccountError("Le lien de récupération est invalide ou a expiré.", 403)
            encryption = wire.decode(data["public_key"], 1, 512)
            signing = wire.decode(data["signing_key"], 1, 512)
            signing_key = crypto.public_key(signing)
            if crypto.public_key(encryption).n == signing_key.n:
                raise AccountError("Encryption and signing require distinct keys.")
            crypto.verify_auth(BROWSER_RECOVERY, name, grant_digest, signing_key, wire.decode(data["proof"], wire.RSA_BYTES))
            if grant["kind"] == BROWSER_RECOVERY_DONE:
                if row["public_key"] != encryption or accounts.signing_public(name) != signing:
                    raise AccountError("Ce lien de récupération a déjà été utilisé.", 409)
                return JSONResponse({"ok": True})
            used = db.execute("""SELECT 1 FROM users WHERE public_key IN (?,?)
                UNION ALL SELECT 1 FROM browser_identities WHERE signing IN (?,?)""",
                (encryption, signing, encryption, signing)).fetchone()
            if used:
                raise AccountError("This browser identity is already registered.", 409)
            db.execute("UPDATE users SET public_key=? WHERE name=?", (encryption, name))
            db.execute("UPDATE browser_identities SET signing=? WHERE name=?", (signing, name))
            db.execute("UPDATE account_tokens SET kind=? WHERE digest=?", (BROWSER_RECOVERY_DONE, grant_digest))
            db.execute("DELETE FROM account_tokens WHERE name=? AND kind IN ('session','ticket','reset')", (name,))
            accounts.log("browser_identity_replaced", name)
        await self.revoke(name)
        self.changed()
        return JSONResponse({"ok": True})

    async def verify_code(self, request):
        self.limit(request)
        data = await self.payload(request)
        code = data.get("code")
        if not isinstance(code, str) or len(code) != 6 or not code.isascii() or not code.isdecimal():
            raise AccountError("Enter the six-digit code from your email.")
        enrollment = data.get("enrollment")
        row = self.accounts.require(enrollment, "enrollment")
        if row["verified"]:
            raise AccountError("This email address is already verified.", 409)
        db = self.accounts.db

        def latest():
            return db.execute("""SELECT token.digest, codes.verifier FROM email_verification_codes codes
                JOIN account_tokens token ON token.digest=codes.token_digest
                WHERE token.name=? AND token.kind='verify' AND token.expires>?
                ORDER BY token.created DESC LIMIT 1""", (row["name"], int(time.time()))).fetchone()

        with db:
            db.execute("BEGIN IMMEDIATE")
            issued = latest()
            if not issued:
                raise AccountError("This code has expired. Request a new verification email.", 410)
            attempted = db.execute("UPDATE email_verification_codes SET attempts=attempts+1 WHERE token_digest=? AND attempts<5",
                                   (issued["digest"],)).rowcount
            if not attempted:
                raise AccountError("Too many attempts for this code. Request a new verification email.", 429)
        async with self.hash_slots:
            valid = await asyncio.to_thread(verify_password, issued["verifier"], code)
        if not valid:
            raise AccountError("This verification code is incorrect.")
        with db:
            db.execute("BEGIN IMMEDIATE")
            current = self.accounts.require(enrollment, "enrollment")
            active = latest()
            if current["verified"] or not active or active["digest"] != issued["digest"]:
                raise AccountError("This code has expired or was already used.", 410)
            self.accounts.verify_email(row["name"])
            state = account_state(self.accounts.by_name(row["name"]))
        return JSONResponse({"state": state})

    async def register(self, request):
        self.limit(request)
        data = await self.payload(request)
        wire.fields(data, ("email", "first", "last", "title", "department", "password", "public_key", "signing_key", "invite", "avatar"))
        profile = {field: clean(data[field], field) for field in ("first", "last", "title", "department")}
        profile.update(email=email(data["email"]), avatar=avatar(data["avatar"]))
        secret = strong_password(data["password"], profile["email"])
        public = wire.decode(data["public_key"], 1, 512)
        signing = wire.decode(data["signing_key"], 1, 512)
        if crypto.public_key(public).n == crypto.public_key(signing).n:
            raise AccountError("Encryption and signing require distinct keys.")
        invite = clean(data["invite"], "invitation code", 60, required=False)
        async with self.hash_slots:
            verifier = await asyncio.to_thread(HASHER.hash, secret)
        if not invite and self.accounts.invite_only():
            raise AccountError("A valid invitation is required to join this organization.", 403)
        def save_identity(name):
            exists = self.accounts.db.execute("""SELECT 1 FROM browser_identities JOIN users USING(name)
                WHERE signing=? OR public_key=?""", (signing, public)).fetchone()
            if exists:
                raise AccountError("This browser identity is already registered.", 409)
            self.accounts.db.execute("INSERT INTO browser_identities VALUES(?,?)", (name, signing))
        name, enrollment = self.accounts.create(profile, verifier, public, invite, register_identity=save_identity,
                                                employee_invites_only=True)
        delivery_error = ""
        # The browser can open its verification screen before contacting the email provider.
        deferred = request.query.get("delivery") == "deferred"
        if not deferred:
            try:
                await self.send_mail(self.accounts.by_name(name), "verify")
            except AccountError as exc:
                delivery_error = str(exc)
        sent = not deferred and not delivery_error
        return JSONResponse({"enrollment": enrollment, "email": profile["email"], "sent": sent,
                             "error": delivery_error, "retry_after": MAIL_INTERVAL if sent else 0}, status_code=201)

    async def confirm(self, request):
        await super().confirm(request)
        if request.path == "/verify":
            title, detail = "Email successfully verified!", "Your email address has been successfully verified."
        else:
            title, detail = "Password updated", "Sign in with your new password. Your encrypted history still requires your browser keys."
        return page(title, detail, '<a class="cta" href="/login">Continue to SecureConnect</a>')

    async def admin_action(self, request):
        data = await self.payload(request)
        admin = self.auth(request, admin=True)
        action = data.get("action")
        if not isinstance(action, str):
            raise AccountError("Unknown administrative action.")
        if action in MEMBER_ACTIONS:
            return await self.change_member(admin, action, data)
        if action in ("security_policy", "room_archive"):
            return await self.change_policy(admin, action, data)
        if action == "company" and self.accounts.role(admin) != "super_admin":
            raise AccountError("Only a Super Admin can change the organization name.", 403)
        if action in ("company", "department_add", "department_rename", "department_remove"):
            return await super().admin_action(request)
        if action != "invite":
            raise AccountError("Unknown administrative action.")
        address = email(data.get("email"))
        code = self.accounts.invite(address, admin["name"])
        error = ""
        try:
            if not self.mail.settings.configured:
                raise AccountError("SMTP is not configured. Share the invitation code through a private channel.", 503)
            async with self.mail_slots:
                await asyncio.to_thread(self.mail.send, {"email": address, "first": "there"}, "invite", code)
            with self.accounts.db:
                self.accounts.log("invitation_email_sent", admin["name"])
        except AccountError as exc:
            error = str(exc)
        except (OSError, http.client.HTTPException, smtplib.SMTPException, ValueError):
            error = "The invitation was created but the SMTP server could not accept it. Share the code privately."
        return JSONResponse({"code": code, "sent": not error, "error": error})

    def auth(self, request, admin=False):
        try:
            return super().auth(request, admin)
        except AccountError as exc:
            if exc.status == 403 and admin:
                token = request.headers.get("Authorization", "").removeprefix("Bearer ")
                session = self.accounts.token(token, "session")
                if session:
                    with self.accounts.db:
                        self.accounts.log("access_denied", session["name"])
            raise

    def mfa_identity(self, request):
        token = request.headers.get("Authorization", "").removeprefix("Bearer ")
        return token, self.accounts.require(token, admin=True, allow_mfa=True)

    async def send_mfa_code(self, request):
        self.limit(request)
        token, row = self.mfa_identity(request)
        if not self.mail.settings.configured:
            raise AccountError("Email delivery is not configured. Contact your administrator.", 503)
        code, nonce = self.accounts.mfa.issue_code(row["name"], token)
        try:
            async with self.mail_slots:
                await asyncio.to_thread(self.mail.send_admin_code, row, code, ADMIN_EMAIL_TTL // 60)
        except (OSError, http.client.HTTPException, smtplib.SMTPException, ValueError) as exc:
            self.accounts.mfa.cancel_delivery(token, nonce)
            raise AccountError("The verification email could not be sent. Try again shortly.", 503) from exc
        return JSONResponse({"retry_after": ADMIN_EMAIL_INTERVAL})

    async def verify_mfa(self, request):
        self.limit(request)
        data = await self.payload(request)
        token, row = self.mfa_identity(request)
        self.accounts.mfa.verify(row["name"], token, data.get("code"))
        with self.accounts.db:
            self.accounts.log("browser_connected", row["name"])
        self.changed()
        return JSONResponse({"profile": {**self.accounts.profile(row), "mfa_pending": False}})

    async def logout(self, request):
        token = request.headers.get("Authorization", "").removeprefix("Bearer ")
        row = self.accounts.require(token, allow_mfa=True)
        self.accounts.revoke(token)
        await self.revoke(row["name"], token)
        return JSONResponse({"ok": True})

    async def lab_scenario(self, request):
        from .security_lab import SCENARIOS, simulate

        self.auth(request, admin=True)
        data = await self.payload(request)
        scenario = data.get("scenario")
        if not isinstance(scenario, str) or scenario not in SCENARIOS:
            raise AccountError("Choose a valid synthetic scenario.")
        if self.lab_scenario_slots.locked():
            raise AccountError("A scenario is already running. Try again shortly.", 429)
        async with self.lab_scenario_slots:
            result = await asyncio.to_thread(simulate, scenario)
        return JSONResponse(result)

    async def lab_benchmark(self, request):
        account = self.auth(request, admin=True)["name"]
        data = await self.payload(request)
        allowed = {1024, 100 * 1024, 1024**2, 10 * 1024**2, 50 * 1024**2}
        sizes, repeat = data.get("sizes"), data.get("repetitions")
        if (not isinstance(sizes, list) or not 1 <= len(sizes) <= 5 or any(type(size) is not int or size not in allowed for size in sizes)
                or type(repeat) is not int or not 2 <= repeat <= 5):
            raise AccountError("Choose standard fixture sizes and 2–5 repetitions.")
        sizes = tuple(sorted(set(sizes)))
        background = data.get("background") is True
        run = self.lab_benchmarks.get(account)
        if run is not None and not run.task.done():
            if background and (run.sizes, run.repetitions) == (sizes, repeat):
                return JSONResponse(run.status(), status_code=202)
            raise AccountError("Your benchmark is already running. Wait for its results before starting another.", 409)
        if any(not run.task.done() for run in self.lab_benchmarks.values()):
            raise AccountError("Another administrator’s benchmark is running. Try again after it finishes.", 429)
        run = BenchmarkRun(sizes, repeat, asyncio.create_task(measure_benchmark(sizes, repeat)))
        self.lab_benchmarks[account] = run
        if background:
            return JSONResponse(run.status(), status_code=202)
        results = await asyncio.shield(run.task)
        if results is None:
            raise AccountError("The benchmark failed on this server. Try again.", 500)
        return JSONResponse({"results": results})

    async def lab_benchmark_status(self, request):
        account = self.auth(request, admin=True)["name"]
        run = self.lab_benchmarks.get(account)
        return JSONResponse(run.status() if run else {"state": "idle"})


class RequestAdapter:
    def __init__(self, request, payload, path=None):
        self.headers, self.query = request.headers, request.query_params
        self.path = path or request.url.path
        self.form_path = request.url.path
        self.remote = request.client.host if request.client else "unknown"
        self.content_type = request.headers.get("content-type", "").split(";", 1)[0].lower()
        self.payload = payload

    async def text(self):
        return self.payload.decode("utf-8")

    async def post(self):
        return dict(parse_qsl(await self.text(), keep_blank_values=True, max_num_fields=8))


class SocketAdapter:
    def __init__(self, socket):
        self.socket = socket
        self.request = SimpleNamespace(path="/")
        client = socket.client
        self.remote_address = (client.host, client.port) if client else ("unknown", 0)
        self.lock = asyncio.Lock()

    async def send(self, data):
        async with self.lock:
            try:
                await self.socket.send_text(data)
            except (WebSocketDisconnect, OSError, RuntimeError) as exc:
                raise ConnectionError from exc

    async def recv(self):
        try:
            data = await self.socket.receive_text()
        except (WebSocketDisconnect, KeyError) as exc:
            raise ConnectionError from exc
        if len(data.encode("utf-8")) > wire.FRAME_LIMIT:
            await self.close(1009, "Frame too large")
            raise ConnectionError
        return data

    async def close(self, code=1000, reason=""):
        async with self.lock:
            try:
                await self.socket.close(code, reason)
            except (WebSocketDisconnect, RuntimeError, OSError):
                pass

    def __aiter__(self):
        return self

    async def __anext__(self):
        try:
            return await self.recv()
        except ConnectionError as exc:
            raise StopAsyncIteration from exc


def create_app(db_path=None, mail_settings=None, static=STATIC, *, local_port=None):
    mail_settings = mail_settings or MailSettings.load(default_base_url="http://localhost:3000", allow_local_http=True)
    public = urlsplit(mail_settings.public_url)
    origins = {mail_settings.public_url}
    if public.hostname in ("localhost", "127.0.0.1"):
        origins.update(f"{public.scheme}://{host}:{public.port or (443 if public.scheme == 'https' else 80)}"
                       for host in ("localhost", "127.0.0.1"))
    if local_port is not None:
        origins.update(f"http://{host}:{local_port}" for host in ("localhost", "127.0.0.1"))
    socket_origins = " ".join(origin.replace("https://", "wss://", 1).replace("http://", "ws://", 1)
                              for origin in sorted(origins))
    csp = CSP.replace("connect-src 'self';", f"connect-src 'self' blob: {socket_origins};")
    db_path = db_path or Path(os.getenv("SECURECONNECT_WEB_DB", "server-data/web.sqlite3"))

    @asynccontextmanager
    async def lifespan(app):
        store = RelayStore(db_path)
        try:
            accounts = WebAccounts(store.db)
            relay = BrowserRelay(store, accounts)
            http_limit = Relay(store)
            app.state.relay = relay
            app.state.api = BrowserAPI(accounts, SMTPDelivery(mail_settings, web_links=True), http_limit.allow_auth,
                                       relay.online, relay.revoke, relay.announce_directory)
            app.state.api.lab_scenario_slots = asyncio.Semaphore(1)
            app.state.api.lab_benchmarks = {}
            yield
        finally:
            store.close()

    app = FastAPI(title="SecureConnect Enterprise", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list({urlsplit(origin).hostname for origin in origins}))

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        origin = request.headers.get("origin")
        # The browser can send Origin: null for a form served with Referrer-Policy: no-referrer.
        # Mail forms have no cookie authority; the one-time secret in the form authorizes that action.
        mail_form = request.url.path in ("/verify", "/reset", "/verify-email", "/reset-password")
        same_origin_form = mail_form and origin == "null" and request.headers.get("sec-fetch-site") == "same-origin"
        if request.method == "POST" and origin is not None and origin not in origins and not same_origin_form:
            return JSONResponse({"error": "Unexpected request origin."}, status_code=403)
        response = await call_next(request)
        response.headers.setdefault("Content-Security-Policy", csp)
        response.headers.setdefault("Cache-Control", "no-store")
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(self), geolocation=()"
        if public.scheme == "https" and public.hostname not in ("localhost", "127.0.0.1"):
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    async def service(request, method, path=None):
        api = request.app.state.api
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > 64 * 1024:
                return JSONResponse({"error": "Request body is too large."}, status_code=413)
            body.extend(chunk)
        candidate = await api.errors(RequestAdapter(request, body, path), getattr(api, method))
        if isinstance(candidate, Response):
            return candidate
        return Response(candidate.body, status_code=candidate.status, headers=dict(candidate.headers))

    @app.api_route("/api/{route:path}", methods=["GET", "POST"])
    async def api(request: Request, route: str):
        if route == "health" and request.method == "GET":
            return {"ok": True, "web": (static / "index.html").exists()}
        method = (GET_ROUTES if request.method == "GET" else POST_ROUTES).get(route)
        if not method:
            return JSONResponse({"error": "Endpoint not found."}, status_code=404)
        return await service(request, method)

    @app.api_route("/verify", methods=["GET", "POST"])
    @app.api_route("/reset", methods=["GET", "POST"])
    @app.api_route("/verify-email", methods=["GET", "POST"])
    @app.api_route("/reset-password", methods=["GET", "POST"])
    async def mail_link(request: Request):
        path = "/verify" if request.url.path.startswith("/verify") else "/reset"
        return await service(request, "link" if request.method == "GET" else "confirm", path)

    @app.websocket("/ws")
    async def socket_connection(socket: WebSocket):
        if socket.headers.get("origin") not in origins:
            await socket.close(1008, "Unexpected origin")
            return
        await socket.accept()
        await socket.app.state.relay.handle(SocketAdapter(socket))

    @app.get("/{route:path}")
    async def frontend(route: str):
        if route in CLIENT_ROUTES:
            index = static / "index.html"
            if index.is_file():
                return FileResponse(index, media_type="text/html")
            return Response("Build the SecureConnect frontend with npm run build in web/.", status_code=503,
                            media_type="text/plain")
        if route.startswith("assets/") or route == "logo.svg":
            path = (static / route).resolve()
            if path.is_relative_to(static.resolve()) and path.is_file():
                mime = mimetypes.guess_type(path)[0]
                return FileResponse(path, media_type=mime,
                                    headers={"Cache-Control": "public, max-age=31536000, immutable"} if route.startswith("assets/") else {})
        return JSONResponse({"error": "Page not found."}, status_code=404)

    return app


class ClassroomServer(uvicorn.Server):
    """Serve the same workspace over loopback HTTP and classroom HTTPS."""

    def __init__(self, config, lan_ip, lan_port, tls):
        super().__init__(config)
        self.lan_ip, self.lan_port, self.tls = lan_ip, lan_port, tls

    async def startup(self, sockets=None):
        await super().startup(sockets=sockets)

        def protocol():
            return self.config.http_protocol_class(config=self.config, server_state=self.server_state,
                                                   app_state=self.lifespan.state)

        try:
            listener = await asyncio.get_running_loop().create_server(protocol, self.lan_ip, self.lan_port, ssl=self.tls)
        except OSError:
            self.should_exit = True
            raise
        self.servers.append(listener)


def classroom_ip(value):
    address = ipaddress.IPv4Address(value)
    if not any(address in ipaddress.IPv4Network(network) for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        raise ValueError("Use the server's private IPv4 address on the classroom network.")
    return str(address)


def send_browser_recovery(path, address, mail):
    if urlsplit(mail.public_url).scheme != "https" or not mail.configured:
        raise AccountError("Browser recovery requires HTTPS and a configured email provider.")
    store = RelayStore(path)
    try:
        accounts = WebAccounts(store.db)
        with store.db:
            store.db.execute("BEGIN IMMEDIATE")
            row = accounts.by_email(email(address))
            if not row or account_state(row) != "active" or accounts.role(row) != "super_admin":
                raise AccountError("An active Super Admin with a verified email address is required.")
            token = accounts.issue(row["name"], BROWSER_RECOVERY, BROWSER_RECOVERY_TTL, replace=True)
        try:
            SMTPDelivery(mail).send_browser_recovery(row, token, BROWSER_RECOVERY_TTL // 60)
        except (OSError, http.client.HTTPException, smtplib.SMTPException, ValueError):
            with store.db:
                store.db.execute("DELETE FROM account_tokens WHERE kind=? AND digest=?", (BROWSER_RECOVERY, digest(token)))
            raise
    finally:
        store.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description="SecureConnect Enterprise web application")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=3000)
    parser.add_argument("--cert", type=Path)
    parser.add_argument("--key", type=Path)
    parser.add_argument("--db", type=Path)
    parser.add_argument("--init-db", action="store_true")
    operator = parser.add_mutually_exclusive_group()
    operator.add_argument("--check-smtp", action="store_true", help="Verify SMTP TLS and credentials without sending mail")
    operator.add_argument("--send-browser-recovery", metavar="EMAIL", help="Email a one-time browser key recovery link to a verified Super Admin")
    parser.add_argument("--allow-local-browser", action="store_true", help="Also allow the local browser origin behind an HTTPS tunnel")
    parser.add_argument("--lan-ip", help="Add a private IPv4 HTTPS listener for classroom browsers")
    parser.add_argument("--lan-port", type=int, default=3443)
    args = parser.parse_args(argv)
    if bool(args.cert) != bool(args.key):
        parser.error("Use --cert and --key together.")
    if args.allow_local_browser and (args.host != "127.0.0.1" or args.cert):
        parser.error("--allow-local-browser requires a loopback HTTP listener.")
    if args.lan_ip:
        if args.host != "127.0.0.1" or not args.cert or not 1 <= args.lan_port <= 65535:
            parser.error("Classroom mode requires loopback HTTP, a valid LAN port, and --cert with --key.")
        try:
            args.lan_ip = classroom_ip(args.lan_ip)
            lan_tls = server_tls(args.cert, args.key)
        except (ValueError, OSError) as exc:
            parser.error(str(exc))
    if args.init_db:
        store = RelayStore(args.db or Path(os.getenv("SECURECONNECT_WEB_DB", "server-data/web.sqlite3")))
        try:
            BrowserRelay(store, WebAccounts(store.db))
        finally:
            store.close()
        return
    local_origin = f"{'https' if args.cert and not args.lan_ip else 'http'}://localhost:{args.port}"
    try:
        mail = MailSettings.load(default_base_url=local_origin, allow_local_http=True)
    except ValueError as exc:
        parser.exit(2, f"Configuration: {exc}\n")
    if args.check_smtp:
        if mail.provider != "smtp":
            parser.exit(2, "EMAIL_PROVIDER is not smtp. Select smtp to run this check.\n")
        if not mail.configured:
            parser.exit(2, "SMTP is not configured. Set SMTP_USERNAME and SMTP_PASSWORD in .env for Gmail.\n")
        try:
            SMTPDelivery(mail, web_links=True).check_smtp()
        except smtplib.SMTPAuthenticationError as exc:
            parser.exit(1, f"SMTP authentication rejected (code {exc.smtp_code}). Check the sender address and app password.\n")
        except (OSError, smtplib.SMTPException, AccountError, ValueError) as exc:
            parser.exit(1, f"Secure SMTP connection failed ({type(exc).__name__}). Check host, port, TLS mode and outbound access.\n")
        transport = "STARTTLS" if mail.uses_starttls else "TLS"
        status = "credentials accepted" if mail.username else "no authentication configured for this relay"
        print(f"SMTP {transport}: {status}. Verification origin: {mail.public_url}")
        return
    if args.send_browser_recovery:
        if not args.db or not args.db.is_file():
            parser.error("Browser recovery requires --db pointing to an existing database.")
        try:
            send_browser_recovery(args.db, args.send_browser_recovery, mail)
        except (OSError, http.client.HTTPException, smtplib.SMTPException, AccountError, ValueError) as exc:
            parser.exit(1, f"Browser recovery email could not be sent ({type(exc).__name__}).\n")
        print("Browser recovery email accepted by the email provider.")
        return
    if args.lan_ip:
        mail = replace(mail, public_url=f"https://{args.lan_ip}:{args.lan_port}")
        app = create_app(args.db, mail, local_port=args.port)
        config = uvicorn.Config(app, host=args.host, port=args.port, access_log=False, ws_max_size=wire.FRAME_LIMIT,
                                ws_per_message_deflate=False)
        ClassroomServer(config, args.lan_ip, args.lan_port, lan_tls).run()
        return
    app = create_app(args.db, mail, local_port=args.port if args.allow_local_browser else None)
    uvicorn.run(app, host=args.host, port=args.port, access_log=False, ws_max_size=wire.FRAME_LIMIT,
                ws_per_message_deflate=False, ssl_certfile=str(args.cert) if args.cert else None,
                ssl_keyfile=str(args.key) if args.key else None,
                forwarded_allow_ips=os.getenv("SECURECONNECT_TRUSTED_PROXY", "127.0.0.1"))
