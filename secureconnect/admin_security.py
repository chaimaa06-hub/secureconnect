"""Web administration migrations, privileged roles and email verification."""

import hmac
import os
import secrets
import time
from pathlib import Path

from .accounts import AccountError, SESSION_TTL, digest

ADMIN_EMAIL_TTL = 300
ADMIN_PENDING_TTL = 900
ADMIN_EMAIL_INTERVAL = 60


def migrate(db):
    db.executescript("""
        BEGIN IMMEDIATE;
        CREATE TABLE IF NOT EXISTS super_admins(name TEXT PRIMARY KEY REFERENCES accounts(name));
        CREATE TABLE IF NOT EXISTS account_dispositions(name TEXT PRIMARY KEY REFERENCES accounts(name),
            status TEXT NOT NULL CHECK(status IN ('rejected','deleted')));
        CREATE TABLE IF NOT EXISTS admin_totp(name TEXT PRIMARY KEY REFERENCES accounts(name),
            sealed BLOB NOT NULL, last_step INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS admin_recovery(name TEXT NOT NULL REFERENCES accounts(name),
            code_digest BLOB NOT NULL, PRIMARY KEY(name,code_digest));
        CREATE TABLE IF NOT EXISTS admin_mfa_sessions(digest BLOB PRIMARY KEY REFERENCES account_tokens(digest) ON DELETE CASCADE,
            draft BLOB, verified INTEGER NOT NULL DEFAULT 0, attempts INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS admin_email_challenges(
            session_digest BLOB PRIMARY KEY REFERENCES admin_mfa_sessions(digest) ON DELETE CASCADE,
            nonce BLOB NOT NULL, verifier BLOB NOT NULL, expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS admin_policies(name TEXT PRIMARY KEY, enabled INTEGER NOT NULL CHECK(enabled IN (0,1)));
        CREATE TABLE IF NOT EXISTS archived_rooms(id TEXT PRIMARY KEY);
        CREATE INDEX IF NOT EXISTS security_events_by_type ON security_events(event,id);
        CREATE INDEX IF NOT EXISTS security_events_by_actor ON security_events(event,actor,created);
        DELETE FROM account_tokens WHERE kind IN ('session','ticket')
            AND name IN (SELECT name FROM accounts WHERE role='admin')
            AND NOT EXISTS (SELECT 1 FROM web_schema WHERE version=3);
        INSERT OR IGNORE INTO web_schema VALUES(2);
        INSERT OR IGNORE INTO web_schema VALUES(3);
        COMMIT;
    """)


def bootstrap_super_admin(accounts, address):
    db = accounts.db
    with db:
        db.execute("BEGIN IMMEDIATE")
        row = accounts.by_email(address)
        if not row:
            raise AccountError("No web account has this email address. Use the address from your web profile or register it first.")
        if row["disabled"]:
            raise AccountError("This account is suspended or rejected and cannot be promoted.")
        if not row["verified"]:
            raise AccountError("Verify this account's email using its activation link before promoting it.")
        if not db.execute("SELECT 1 FROM browser_identities WHERE name=?", (row["name"],)).fetchone():
            raise AccountError("Use an account registered in the web application.")
        if db.execute("SELECT 1 FROM super_admins").fetchone():
            raise AccountError("A Super Admin already exists. Manage further roles in the administration dashboard.")
        name = row["name"]
        db.execute("UPDATE accounts SET role='admin',approved=1 WHERE name=?", (name,))
        db.execute("INSERT INTO super_admins VALUES (?)", (name,))
        db.execute("DELETE FROM invitations WHERE role='admin'")
        db.execute("DELETE FROM account_tokens WHERE name=?", (name,))
        accounts.log("bootstrap_super_admin", None, name)


class AdminMFA:
    def __init__(self, accounts):
        self.accounts = accounts
        self.db = accounts.db
        self._key = None

    def key(self):
        if self._key is not None:
            return self._key
        location = self.db.execute("PRAGMA database_list").fetchone()[2]
        if not location:
            self._key = secrets.token_bytes(32)
            return self._key
        path = Path(location).with_suffix(".mfa-key")
        try:
            if not path.exists():
                if self.db.execute("SELECT 1 FROM admin_email_challenges LIMIT 1").fetchone():
                    raise AccountError("The administrator verification storage key is unavailable.", 503)
                with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
                    stream.write(secrets.token_bytes(32))
            key = path.read_bytes()
        except OSError as exc:
            raise AccountError("Administrator verification storage is unavailable.", 503) from exc
        if len(key) != 32:
            raise AccountError("The administrator verification storage key is invalid.", 503)
        self._key = key
        return key

    def session(self, token):
        return self.db.execute("SELECT * FROM admin_mfa_sessions WHERE digest=?", (digest(token),)).fetchone()

    def passed(self, token):
        row = self.session(token)
        return bool(row and row["verified"])

    def initialize(self, token):
        self.db.execute("INSERT INTO admin_mfa_sessions(digest) VALUES (?)", (digest(token),))

    def verifier(self, session_digest, nonce, code):
        return hmac.digest(self.key(), b"SecureConnect admin email v1\0" + session_digest + nonce + code.encode("ascii"), "sha256")

    def issue_code(self, name, token):
        session_digest = digest(token)
        now = int(time.time())
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            session = self.session(token)
            if not session or session["verified"]:
                raise AccountError("This sign-in request is no longer pending.", 409)
            if session["attempts"] >= 5:
                raise AccountError("Too many attempts. Sign in again to request a new code.", 429)
            sent = self.db.execute("""SELECT count(*),max(created) FROM security_events
                WHERE event='admin_mfa_email_requested' AND actor=? AND created>?""", (name, now - 900)).fetchone()
            if sent[0] >= 5:
                raise AccountError("Too many code requests. Wait 15 minutes before trying again.", 429)
            if sent[1] is not None and sent[1] + ADMIN_EMAIL_INTERVAL > now:
                wait = sent[1] + ADMIN_EMAIL_INTERVAL - now
                raise AccountError(f"Wait {wait} seconds before requesting another code.", 429)
            code = f"{secrets.randbelow(1_000_000):06d}"
            nonce = secrets.token_bytes(16)
            encoded = self.verifier(session_digest, nonce, code)
            self.db.execute("INSERT OR REPLACE INTO admin_email_challenges VALUES (?,?,?,?)",
                            (session_digest, nonce, encoded, now + ADMIN_EMAIL_TTL))
            self.accounts.log("admin_mfa_email_requested", name)
        return code, nonce

    def cancel_delivery(self, token, nonce):
        with self.db:
            self.db.execute("DELETE FROM admin_email_challenges WHERE session_digest=? AND nonce=?", (digest(token), nonce))

    def verify(self, name, token, code):
        if not isinstance(code, str) or len(code) != 6 or not code.isascii() or not code.isdecimal():
            raise AccountError("Enter the six-digit code from your email.")
        now = int(time.time())
        session_digest = digest(token)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            session = self.session(token)
            if not session or session["verified"]:
                raise AccountError("This code has already been used or the session has ended.", 409)
            if session["attempts"] >= 5:
                raise AccountError("Too many attempts. Sign in again to request a new code.", 429)
            failures = self.db.execute("""SELECT count(*) FROM security_events WHERE event='admin_mfa_failed'
                AND actor=? AND created>?""", (name, now - 300)).fetchone()[0]
            if failures >= 10:
                raise AccountError("Too many attempts. Wait five minutes before trying again.", 429)
            challenge = self.db.execute("SELECT * FROM admin_email_challenges WHERE session_digest=? AND expires>?",
                                        (session_digest, now)).fetchone()
            if not challenge:
                raise AccountError("This code has expired. Request a new code.", 410)
            accepted = hmac.compare_digest(challenge["verifier"], self.verifier(session_digest, challenge["nonce"], code))
            if accepted:
                self.db.execute("DELETE FROM admin_email_challenges WHERE session_digest=?", (session_digest,))
                self.db.execute("UPDATE admin_mfa_sessions SET verified=1 WHERE digest=?", (session_digest,))
                self.db.execute("UPDATE account_tokens SET expires=? WHERE digest=?", (now + SESSION_TTL, session_digest))
            else:
                self.db.execute("UPDATE admin_mfa_sessions SET attempts=attempts+1 WHERE digest=?", (session_digest,))
            self.accounts.log("admin_mfa_verified" if accepted else "admin_mfa_failed", name)
        if not accepted:
            raise AccountError("This code is invalid or has already been used.", 401)
