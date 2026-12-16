"""HTTPS account and administration routes and real transactional SMTP delivery."""

import asyncio
import html
import http.client
import json
import logging
import secrets
import smtplib
import ssl
import struct
import time
from contextlib import contextmanager
from email.message import EmailMessage
from email.headerregistry import Address
from urllib.parse import quote

from aiohttp import web

from . import crypto, protocol as wire
from .accounts import AccountError, HASHER, MAIL_INTERVAL, MAIL_TTL, account_state, clean, digest, email, strong_password, verify_password

LOG = logging.getLogger("secureconnect.accounts")

PAGE_CSS = """
body{background:#f1f5f9;color:#0f172a;font:16px system-ui;margin:0;padding:36px 16px}
main{max-width:520px;margin:7vh auto;background:#fff;padding:34px;border-radius:18px;box-shadow:0 12px 35px #0f172a12}
.brand{color:#047857;font-weight:750;letter-spacing:.01em} h1{font-size:30px;line-height:1.1;color:#1e293b} p{line-height:1.55}
button,a.cta{display:inline-block;background:#047857;color:white;border:0;border-radius:8px;padding:12px 17px;text-decoration:none;font:inherit;cursor:pointer}
label{display:block;margin:12px 0}input{display:block;box-sizing:border-box;width:100%;border:1px solid #94a3b8;border-radius:7px;padding:9px;margin-top:5px;font:inherit}
"""


def page(title, details, contents="", status=200):
    markup = (f'<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" '
              f'content="width=device-width, initial-scale=1"><title>{html.escape(title)}</title>'
              f'<style>{PAGE_CSS}</style><main><p class="brand">SecureConnect Enterprise</p>'
              f'<h1>{html.escape(title)}</h1><p>{html.escape(details)}</p>{contents}</main></html>')
    return web.Response(text=markup, content_type="text/html", status=status)


class SMTPDelivery:
    def __init__(self, settings, *, web_links=False):
        self.settings = settings
        self.web_links = web_links

    def send(self, row, kind, token, code=None):
        config = self.settings
        if not config.configured:
            raise AccountError("Email delivery is unavailable. Contact your administrator.", 503)
        verify = kind == "verify"
        invitation = kind == "invite"
        path = {"verify": "verify-email", "reset": "reset-password"}[kind] if self.web_links and not invitation else kind
        url = (f"{config.public_url}/register#invite={quote(token, safe='')}" if invitation else
               f"{config.public_url}/{path}?token={quote(token, safe='')}")
        call = "Join your workspace" if invitation else "Verify my email address" if verify else "Reset my password"
        subject = ("You’re invited to SecureConnect Enterprise" if invitation else
                   "Verify your SecureConnect Enterprise account" if verify else "Reset your SecureConnect Enterprise password")
        expiration = "24 hours" if invitation else "30 minutes"
        support = config.support or config.sender
        code_text = f"Your verification code: {code}\n\n" if code else ""
        code_html = f"<p>Your verification code is <strong>{code}</strong>.</p>" if code else ""
        message = EmailMessage()
        message["To"], message["From"], message["Subject"] = row["email"], Address(config.sender_name, addr_spec=config.sender), subject
        message.set_content(f"Hello {row['first']},\n\n{code_text}{call}: {url}\n\nThis verification request expires in {expiration}. "
                            f"If you did not request it, ignore this email. Support: {support}")
        message.add_alternative(f'''<!doctype html><html lang="en"><body style="background:#f1f5f9;color:#0f172a;
font:16px Arial,sans-serif;padding:22px"><main style="max-width:560px;margin:auto;background:white;padding:26px;border-radius:14px">
<div style="background:#047857;color:white;border-radius:8px;padding:8px;display:inline-block;font-weight:bold">SC</div>
<strong> SecureConnect Enterprise</strong><h1 style="font-size:25px">{html.escape(subject)}</h1>
<p>Hello {html.escape(row['first'])},</p><p>{'Welcome to your secure workspace.' if verify or invitation else 'A password reset was requested for your account.'}</p>
{code_html}
<p><a href="{html.escape(url, quote=True)}" style="display:inline-block;padding:12px 18px;background:#047857;border-radius:7px;
color:white;text-decoration:none;font-weight:bold">{call}</a></p><p>This single-use link expires in {expiration}.</p>
<p>If you did not request this, ignore the email. Support: {html.escape(support)}</p></main></body></html>''', subtype="html")
        self.deliver(message)

    def send_admin_code(self, row, code, minutes):
        config = self.settings
        message = EmailMessage()
        message["To"] = row["email"]
        message["From"] = Address(config.sender_name, addr_spec=config.sender)
        message["Subject"] = "SecureConnect Enterprise administrator sign-in code"
        message.set_content(f"Your administrator sign-in code: {code}\n\n"
                            f"This one-time code expires in {minutes} minutes. Enter it in your SecureConnect sign-in window.\n"
                            "If you did not request this code, ignore the message. Never share the code.\n")
        self.deliver(message)

    def send_browser_recovery(self, row, token, minutes):
        config = self.settings
        message = EmailMessage()
        message["To"] = row["email"]
        message["From"] = Address(config.sender_name, addr_spec=config.sender)
        message["Subject"] = "SecureConnect — Remplacer les clés de ton navigateur"
        url = f"{config.public_url}/recover-browser#token={token}"
        message.set_content(
            f"Ouvre ce lien dans le profil de navigateur que tu utiliseras avec SecureConnect :\n\n{url}\n\n"
            f"Ce lien est valable {minutes} minutes. Saisis le mot de passe actuel de ton compte dans SecureConnect.\n"
            "Les anciens échanges restent chiffrés avec les clés d’origine. Ignore ce message si tu as reçu ce lien par erreur."
        )
        self.deliver(message)

    def deliver(self, message):
        config = self.settings
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        if config.provider == "resend":
            connection = http.client.HTTPSConnection("api.resend.com", timeout=12, context=context)
            try:
                data = {"from": str(message["From"]), "to": [str(message["To"])], "subject": str(message["Subject"]),
                        "text": message.get_body(preferencelist=("plain",)).get_content()}
                html_body = message.get_body(preferencelist=("html",))
                if html_body is not None:
                    data["html"] = html_body.get_content()
                connection.request("POST", "/emails", json.dumps(data).encode("utf-8"), {"Content-Type": "application/json",
                                                                "Authorization": f"Bearer {config.resend_key}"})
                response = connection.getresponse()
                if response.status not in (200, 201) or not json.loads(response.read(16384)).get("id"):
                    raise OSError("The mail provider rejected the request.")
            finally:
                connection.close()
            return
        with self.smtp_connection(context) as smtp:
            smtp.send_message(message)

    @contextmanager
    def smtp_connection(self, context=None):
        config = self.settings
        if config.provider != "smtp" or not config.configured:
            raise AccountError("SMTP is not configured. Set the sender and credentials in the server’s .env.", 503)
        if config.host.lower() == "smtp.gmail.com" and (config.port, config.uses_starttls) not in ((587, True), (465, False)):
            raise AccountError("Gmail port 587 requires SMTP_STARTTLS=true.")
        if context is None:
            context = ssl.create_default_context()
            context.minimum_version = ssl.TLSVersion.TLSv1_2
        connection = (smtplib.SMTP(config.host, config.port, timeout=12) if config.uses_starttls else
                      smtplib.SMTP_SSL(config.host, config.port, timeout=12, context=context))
        with connection as smtp:
            if config.uses_starttls:
                smtp.ehlo()
                smtp.starttls(context=context)
                smtp.ehlo()
            if config.username:
                smtp.login(config.username, config.password)
            yield smtp

    def check_smtp(self):
        with self.smtp_connection() as smtp:
            code, _ = smtp.noop()
            if code != 250:
                raise OSError("The SMTP server rejected the connection check.")


def avatar(value):
    if value == "":
        return ""
    raw = wire.decode(value, 33, 16 * 1024)
    if raw[:16] != b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR" or any(
            not 1 <= dim <= 128 for dim in struct.unpack(">II", raw[16:24])):
        raise AccountError("Choose a PNG profile photo up to 128 × 128 pixels.")
    return value


class EnterpriseAPI:
    def __init__(self, accounts, mail, limiter, online, revoke, changed):
        self.accounts, self.mail, self.limiter = accounts, mail, limiter
        self.online, self.revoke, self.changed = online, revoke, changed
        self.hash_slots = asyncio.Semaphore(2)
        self.mail_slots = asyncio.Semaphore(3)
        self.dummy = HASHER.hash("unused verification input")

    def application(self):
        app = web.Application(client_max_size=64 * 1024, middlewares=[self.errors])
        app.add_routes([
            web.get("/api/departments", self.departments), web.post("/api/register", self.register),
            web.post("/api/enrollment", self.enrollment), web.post("/api/resend", self.resend),
            web.post("/api/change-email", self.change_email), web.post("/api/login", self.login),
            web.post("/api/forgot", self.forgot), web.get("/verify", self.link), web.get("/reset", self.link),
            web.post("/verify", self.confirm), web.post("/reset", self.confirm),
            web.get("/api/profile", self.profile), web.post("/api/profile", self.update_profile),
            web.post("/api/password", self.change_password), web.post("/api/logout", self.logout),
            web.get("/api/directory", self.directory), web.get("/api/devices", self.devices),
            web.post("/api/devices/revoke", self.revoke_device), web.get("/api/admin", self.admin),
            web.post("/api/admin/action", self.admin_action),
        ])
        return app

    @web.middleware
    async def errors(self, request, handler):
        browser = request.path in ("/verify", "/reset")
        try:
            response = await handler(request)
        except (AccountError, wire.ProtocolError, crypto.CryptoError) as exc:
            status = getattr(exc, "status", 400)
            response = (page("This request could not be completed", str(exc), status=status) if browser else
                        web.json_response({"error": str(exc)}, status=status))
        except web.HTTPException as exc:
            response = web.json_response({"error": exc.reason}, status=exc.status)
        except Exception:
            LOG.exception("Enterprise request failed")
            response = web.json_response({"error": "SecureConnect could not complete the request."}, status=500)
        response.headers.update({"Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
                                 "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
                                 "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'"})
        return response

    def limit(self, request, scope="auth"):
        if not self.limiter(f"{scope}:{request.remote or 'unknown'}"):
            raise AccountError("Too many attempts. Wait a moment and try again.", 429)

    async def payload(self, request):
        if request.content_type != "application/json":
            raise AccountError("Expected JSON data.", 415)
        return wire.parse(await request.text())

    def auth(self, request, admin=False):
        return self.accounts.require(request.headers.get("Authorization", "").removeprefix("Bearer "), admin=admin)

    def public_user(self, row):
        result = self.accounts.profile(row)
        result.pop("role")
        result.pop("state")
        result["online"] = self.online(row["name"])
        return result

    async def send_mail(self, row, kind):
        if not self.mail.settings.configured:
            provider = "SMTP" if self.mail.settings.provider == "smtp" else "the transactional email provider"
            raise AccountError(f"Email is unavailable because {provider} has not been configured. Contact your administrator.", 503)
        code = None
        verifier = None
        if kind == "verify" and self.mail.web_links:
            code = f"{secrets.randbelow(1_000_000):06d}"
            async with self.hash_slots:
                verifier = await asyncio.to_thread(HASHER.hash, code)
        with self.accounts.db:
            if kind == "verify":
                current = self.accounts.by_name(row["name"])
                if not current or current["disabled"] or current["verified"] or current["email"] != row["email"]:
                    raise AccountError("This email verification request is no longer current.", 409)
            token = self.accounts.issue(row["name"], kind, MAIL_TTL, throttle=MAIL_INTERVAL)
            if verifier:
                self.accounts.db.execute("INSERT INTO email_verification_codes(token_digest,verifier) VALUES (?,?)",
                                         (digest(token), verifier))
        try:
            async with self.mail_slots:
                await asyncio.to_thread(self.mail.send, row, kind, token, code)
        except (OSError, http.client.HTTPException, smtplib.SMTPException, ValueError) as exc:
            with self.accounts.db:
                self.accounts.db.execute("DELETE FROM account_tokens WHERE digest=?", (digest(token),))
                self.accounts.log("mail_delivery_failed", row["name"])
            LOG.warning("Email delivery failed (%s)", type(exc).__name__)
            raise AccountError("The email could not be sent. Try again or contact your administrator.", 503) from exc
        with self.accounts.db:
            accepted = self.accounts.token(token, kind)
            if accepted:
                self.accounts.db.execute("""DELETE FROM account_tokens WHERE name=? AND kind=?
                    AND digest!=? AND created<=?""", (row["name"], kind, digest(token), accepted["created"]))
            self.accounts.log("verification_email_sent" if kind == "verify" else "password_reset_requested", row["name"])

    async def departments(self, _request):
        company = self.accounts.db.execute("SELECT name FROM companies WHERE id=1").fetchone()[0]
        return web.json_response({"departments": self.accounts.departments(), "company": company})

    async def register(self, request):
        self.limit(request)
        data = await self.payload(request)
        wire.fields(data, ("email", "full_name", "password", "public_key"))
        display = clean(data["full_name"], "full name", 80)
        first, _, last = display.partition(" ")
        profile = {"first": first, "last": last.strip(), "title": "", "department": None, "avatar": "",
                   "email": email(data["email"])}
        secret = strong_password(data["password"], profile["email"])
        public = wire.decode(data["public_key"], 1, 512)
        crypto.public_key(public)
        async with self.hash_slots:
            verifier = await asyncio.to_thread(HASHER.hash, secret)
        name, enrollment = self.accounts.create(profile, verifier, public, "")
        delivery_error = ""
        try:
            await self.send_mail(self.accounts.by_name(name), "verify")
        except AccountError as exc:
            delivery_error = str(exc)
        return web.json_response({"enrollment": enrollment, "email": profile["email"], "sent": not delivery_error,
                                  "error": delivery_error, "retry_after": MAIL_INTERVAL if not delivery_error else 0}, status=201)

    async def enrollment(self, request):
        data = await self.payload(request)
        row = self.accounts.require(data.get("enrollment"), "enrollment")
        return web.json_response({"state": account_state(row), "email": row["email"]})

    async def resend(self, request):
        self.limit(request, "verification-email")
        data = await self.payload(request)
        row = self.accounts.require(data.get("enrollment"), "enrollment")
        if row["verified"]:
            raise AccountError("This email address is already verified.", 409)
        await self.send_mail(row, "verify")
        return web.json_response({"sent": True, "retry_after": MAIL_INTERVAL})

    async def change_email(self, request):
        self.limit(request)
        data = await self.payload(request)
        row = self.accounts.require(data.get("enrollment"), "enrollment")
        replacement = email(data.get("email"))
        if row["verified"] or row["approved"]:
            raise AccountError("Contact your administrator to change this address.", 409)
        with self.accounts.db:
            if self.accounts.by_email(replacement):
                raise AccountError("This email address already has an account.", 409)
            self.accounts.db.execute("UPDATE accounts SET email=? WHERE name=?", (replacement, row["name"]))
            self.accounts.db.execute("DELETE FROM account_tokens WHERE name=? AND kind='verify'", (row["name"],))
        failure = ""
        try:
            await self.send_mail(self.accounts.by_name(row["name"]), "verify")
        except AccountError as exc:
            failure = str(exc)
        return web.json_response({"email": replacement, "sent": not failure, "error": failure,
                                  "retry_after": MAIL_INTERVAL if not failure else 0})

    async def login(self, request):
        self.limit(request)
        data = await self.payload(request)
        address, secret = email(data.get("email")), wire.password(data.get("password"))
        row = self.accounts.by_email(address)
        async with self.hash_slots:
            valid = await asyncio.to_thread(verify_password, row["password"] if row else self.dummy, secret)
        if not valid or not row:
            with self.accounts.db:
                self.accounts.log("authentication_failed", row["name"] if row else None)
            raise AccountError("The email address or password is incorrect.", 401)
        current = self.accounts.by_email(address)
        if not current or current["password"] != row["password"]:
            raise AccountError("Your credentials changed. Sign in again.", 401)
        state = account_state(current)
        if state != "active":
            with self.accounts.db:
                token = self.accounts.issue(current["name"], "enrollment", 86400) if state == "unverified" else None
            return web.json_response({"state": state, "enrollment": token})
        with self.accounts.db:
            ticket = self.accounts.issue(current["name"], "ticket", 90)
        return web.json_response({"state": state, "ticket": ticket, "name": current["name"]})

    async def forgot(self, request):
        self.limit(request)
        data = await self.payload(request)
        if not self.mail.settings.configured:
            raise AccountError("Email delivery is unavailable. Contact your administrator.", 503)
        row = self.accounts.by_email(email(data.get("email")))
        if row and row["verified"] and not row["disabled"]:
            try:
                await self.send_mail(row, "reset")
            except AccountError as exc:
                if exc.status != 429:
                    raise
        return web.json_response({"message": "If this address can reset its password, you’ll receive an email with instructions."})

    async def link(self, request):
        kind = request.path[1:]
        token = request.query.get("token", "")
        if not self.accounts.token(token, kind):
            raise AccountError("The link is invalid, expired, or already used.", 410)
        title = "Verify your email address" if kind == "verify" else "Set a new password"
        fields = ('<label>New password<input name="password" type="password" autocomplete="new-password" required></label>'
                  '<label>Confirm new password<input name="confirm" type="password" autocomplete="new-password" required></label>'
                  if kind == "reset" else "")
        action = html.escape(getattr(request, "form_path", request.path), quote=True)
        return page(title, "Confirm below to continue in SecureConnect Enterprise.",
                    f'<form method="post" action="{action}"><input type="hidden" name="token" value="{html.escape(token)}">'
                    f'{fields}<button type="submit">{title}</button></form>')

    async def confirm(self, request):
        self.limit(request)
        if request.content_type != "application/x-www-form-urlencoded":
            raise AccountError("Submit the form in your browser.", 415)
        kind = request.path[1:]
        data = await request.post()
        token = data.get("token")
        row = self.accounts.token(token, kind)
        if row is None:
            raise AccountError("The link is invalid, expired, or already used.", 410)
        verifier = None
        if kind == "reset":
            if data.get("password") != data.get("confirm"):
                raise AccountError("The two passwords must match.")
            password = strong_password(data.get("password"), self.accounts.by_name(row["name"])["email"])
            async with self.hash_slots:
                verifier = await asyncio.to_thread(HASHER.hash, password)
        self.accounts.redeem(token, kind, verifier)
        if kind == "reset":
            await self.revoke(row["name"])
        title = "Email successfully verified!" if kind == "verify" else "Password updated"
        return page(title, "Return to the SecureConnect desktop window. It will update automatically.")

    async def profile(self, request):
        return web.json_response(self.accounts.profile(self.auth(request)))

    async def update_profile(self, request):
        row = self.auth(request)
        data = await self.payload(request)
        wire.fields(data, ("first", "last", "title", "status", "avatar"))
        fields = [clean(data[field], field) for field in ("first", "last", "title")]
        fields += [clean(data["status"], "status", 120, required=False), avatar(data["avatar"]), row["name"]]
        with self.accounts.db:
            self.accounts.db.execute("UPDATE accounts SET first=?,last=?,title=?,status=?,avatar=? WHERE name=?", fields)
        self.changed()
        return web.json_response(self.accounts.profile(self.accounts.by_name(row["name"])))

    async def change_password(self, request):
        self.limit(request)
        row = self.auth(request)
        data = await self.payload(request)
        old = wire.password(data.get("current"))
        new = strong_password(data.get("password"), row["email"])
        async with self.hash_slots:
            valid = await asyncio.to_thread(verify_password, row["password"], old)
            verifier = await asyncio.to_thread(HASHER.hash, new) if valid else None
        if not valid:
            raise AccountError("The current password is incorrect.", 403)
        self.auth(request)
        with self.accounts.db:
            changed = self.accounts.db.execute("UPDATE accounts SET password=? WHERE name=? AND password=?",
                                               (verifier, row["name"], row["password"])).rowcount
            if not changed:
                raise AccountError("The password has already changed.", 409)
            self.accounts.db.execute("DELETE FROM account_tokens WHERE name=? AND kind IN ('session','ticket','reset')", (row["name"],))
            self.accounts.log("password_changed", row["name"])
        await self.revoke(row["name"])
        return web.json_response({"ok": True})

    async def logout(self, request):
        row = self.auth(request)
        token = request.headers["Authorization"].removeprefix("Bearer ")
        self.accounts.revoke(token)
        await self.revoke(row["name"], token)
        return web.json_response({"ok": True})

    async def directory(self, request):
        row = self.auth(request)
        after = request.query.get("after", "")
        if after:
            wire.username(after)
        results = self.accounts.db.execute("""SELECT * FROM accounts WHERE name>? AND name!=? AND verified=1
            AND approved=1 AND disabled=0 ORDER BY name LIMIT 25""", (after, row["name"])).fetchall()
        return web.json_response({"items": [self.public_user(item) for item in results[:24]], "more": len(results) > 24})

    async def devices(self, request):
        row = self.auth(request)
        records = self.accounts.db.execute("""SELECT digest,created,expires FROM account_tokens WHERE name=? AND kind='session'
            AND expires>? ORDER BY created DESC""", (row["name"], int(time.time()))).fetchall()
        current = digest(request.headers["Authorization"].removeprefix("Bearer "))
        return web.json_response({"sessions": [{"id": item["digest"].hex(), "created": item["created"],
                                               "expires": item["expires"], "current": item["digest"] == current} for item in records]})

    async def revoke_device(self, request):
        row = self.auth(request)
        data = await self.payload(request)
        identifier = wire.fingerprint(data.get("id"))
        raw = bytes.fromhex(identifier)
        with self.accounts.db:
            self.accounts.db.execute("DELETE FROM account_tokens WHERE name=? AND digest=? AND kind='session'", (row["name"], raw))
            self.accounts.log("device_revoked", row["name"])
        await self.revoke(row["name"], token_digest=raw)
        return web.json_response({"ok": True})

    async def admin(self, request):
        self.auth(request, admin=True)
        db = self.accounts.db
        rows = db.execute("SELECT * FROM accounts ORDER BY email LIMIT 500").fetchall()
        states = dict(db.execute("""SELECT CASE WHEN disabled=1 THEN 'disabled' WHEN verified=0 THEN 'unverified'
            WHEN approved=1 THEN 'active' ELSE 'pending' END AS state,count(*) FROM accounts GROUP BY state"""))
        events = db.execute("SELECT * FROM security_events ORDER BY id DESC LIMIT 100").fetchall()
        names = [(row["name"], row["first"], row["last"]) for row in rows]
        return web.json_response({"users": [self.accounts.profile(row) for row in rows], "departments": self.accounts.departments(),
                                  "events": [dict(item) for item in events], "activity": [dict(item) for item in db.execute(
                                      "SELECT created/86400 day, count(*) count FROM security_events GROUP BY day ORDER BY day DESC LIMIT 10")],
                                  "stats": {"employees": sum(states.values()), "active": states.get("active", 0),
                                            "disabled": states.get("disabled", 0),
                                            "pending": states.get("pending", 0) + states.get("unverified", 0),
                                            "online": sum(self.online(name) for name, *_ in names),
                                            "departments": len(self.accounts.departments()), "messages": db.execute("SELECT count(*) FROM messages").fetchone()[0],
                                            "files": db.execute("SELECT count(*) FROM attachments WHERE complete=1").fetchone()[0],
                                            "groups and channels": db.execute("SELECT count(*) FROM rooms").fetchone()[0],
                                            "authentication failures": db.execute("SELECT count(*) FROM security_events WHERE event='authentication_failed'").fetchone()[0]}})

    async def admin_action(self, request):
        actor = self.auth(request, admin=True)["name"]
        data = await self.payload(request)
        action = data.get("action")
        if action == "invite":
            return web.json_response({"code": self.accounts.invite(email(data.get("email")), actor)})
        db = self.accounts.db
        if action in ("company", "department_add", "department_remove", "department_rename"):
            value = clean(data.get("value"), "name")
            with db:
                if action == "company":
                    db.execute("UPDATE companies SET name=? WHERE id=1", (value,))
                elif action == "department_add":
                    db.execute("INSERT OR IGNORE INTO departments VALUES (?)", (value,))
                elif action == "department_remove":
                    db.execute("DELETE FROM departments WHERE name=?", (value,))
                else:
                    replacement = clean(data.get("replacement"), "department name")
                    if replacement in self.accounts.departments():
                        raise AccountError("This department already exists.", 409)
                    db.execute("UPDATE departments SET name=? WHERE name=?", (replacement, value))
                self.accounts.log(action, actor)
        elif action in ("approve", "disable", "enable", "promote", "demote", "assign"):
            name = wire.username(data.get("name"))
            target = self.accounts.by_name(name)
            if not target:
                raise AccountError("The employee was not found.", 404)
            if (name == actor and action in ("disable", "demote")) or (
                    action == "promote" and account_state(target) != "active"):
                raise AccountError("This role or access change is unavailable.", 409)
            with db:
                updates = {"approve": ("approved", 1), "disable": ("disabled", 1), "enable": ("disabled", 0),
                           "promote": ("role", "admin"), "demote": ("role", "employee")}
                if action == "assign":
                    department = clean(data.get("value"), "department")
                    if department not in self.accounts.departments():
                        raise AccountError("Choose an existing department.")
                    db.execute("UPDATE accounts SET department=? WHERE name=?", (department, name))
                else:
                    column, value = updates[action]
                    db.execute(f"UPDATE accounts SET {column}=? WHERE name=?", (value, name))
                if action == "disable":
                    db.execute("DELETE FROM account_tokens WHERE name=?", (name,))
                self.accounts.log(action, actor, name)
            if action == "disable":
                await self.revoke(name)
        else:
            raise AccountError("Unknown administrative action.")
        self.changed()
        return web.json_response({"ok": True})
