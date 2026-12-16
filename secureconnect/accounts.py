"""Enterprise account schema and persistent, digest-only authorization tokens."""

import hashlib
import re
import secrets
import time
from uuid import uuid4

from argon2 import PasswordHasher, profiles
from argon2.exceptions import InvalidHashError, VerificationError

from . import crypto, protocol as wire

DEPARTMENTS = ("IT & Cybersecurity", "Human Resources", "Finance", "Management", "Marketing", "Engineering",
               "Operations", "Sales")
HASHER = PasswordHasher.from_parameters(profiles.RFC_9106_LOW_MEMORY)
MAIL_INTERVAL = 60
MAIL_TTL = 1800
SESSION_TTL = 43200


class AccountError(ValueError):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def email(value):
    if not isinstance(value, str):
        raise AccountError("Enter a valid email address.")
    value = value.strip().lower()
    if (len(value) > 254 or not re.fullmatch(r"[a-z0-9!#$%&'*+/=?^_`{|}~.-]{1,64}@[a-z0-9-]+(?:\.[a-z0-9-]+)+", value)
            or ".." in value or value.startswith(".") or ".@" in value):
        raise AccountError("Enter a valid email address.")
    return value


def clean(value, label, maximum=80, required=True):
    if not isinstance(value, str) or any(ord(char) < 32 or 127 <= ord(char) < 160 or 0xD800 <= ord(char) <= 0xDFFF for char in value):
        raise AccountError(f"Enter a valid {label}.")
    value = value.strip()
    if len(value) > maximum or (required and not value):
        raise AccountError(f"Enter a valid {label} (up to {maximum} characters).")
    return value


def strong_password(value, address=""):
    secret = wire.password(value)
    normalized = value.casefold()
    local = address.partition("@")[0]
    if len(set(normalized)) < 6 or normalized.startswith(("password", "123456", "qwerty", "secureconnect")):
        raise AccountError("Use a longer, less predictable passphrase.")
    if len(local) >= 4 and local in normalized:
        raise AccountError("Choose a passphrase without your email username.")
    return secret


def digest(token):
    if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
        return b""
    return hashlib.sha256(token.encode("ascii")).digest()


def account_state(row):
    if "disposition" in row.keys() and row["disposition"]:
        return row["disposition"]
    if row["disabled"]:
        return "disabled"
    if not row["verified"]:
        return "unverified"
    return "active" if row["approved"] else "pending"


def verify_password(stored, submitted):
    try:
        return HASHER.verify(stored, submitted)
    except (VerificationError, InvalidHashError):
        return False


class Accounts:
    def __init__(self, db):
        self.db = db
        db.executescript("""
            CREATE TABLE IF NOT EXISTS companies(id INTEGER PRIMARY KEY CHECK(id=1), name TEXT NOT NULL);
            INSERT OR IGNORE INTO companies VALUES (1, 'SecureConnect Enterprise');
            CREATE TABLE IF NOT EXISTS departments(name TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS accounts(
                name TEXT PRIMARY KEY REFERENCES users(name), email TEXT UNIQUE NOT NULL,
                first TEXT NOT NULL, last TEXT NOT NULL, department TEXT REFERENCES departments(name) ON UPDATE CASCADE ON DELETE SET NULL,
                title TEXT NOT NULL, password TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','employee')),
                verified INTEGER NOT NULL DEFAULT 0, approved INTEGER NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT '', avatar TEXT NOT NULL DEFAULT '', last_seen INTEGER, created INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS invitations(
                digest BLOB PRIMARY KEY, email TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','employee')),
                expires INTEGER NOT NULL, issuer TEXT
            );
            CREATE TABLE IF NOT EXISTS account_tokens(
                digest BLOB PRIMARY KEY, name TEXT NOT NULL REFERENCES accounts(name),
                kind TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS token_owner ON account_tokens(name, kind, expires);
            CREATE TABLE IF NOT EXISTS email_verification_codes(
                token_digest BLOB PRIMARY KEY REFERENCES account_tokens(digest) ON DELETE CASCADE,
                verifier TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS security_events(
                id INTEGER PRIMARY KEY, created INTEGER NOT NULL, event TEXT NOT NULL, actor TEXT, subject TEXT
            );
            CREATE TABLE IF NOT EXISTS enterprise_schema(version INTEGER PRIMARY KEY);
        """)
        with self.db:
            seeded = self.db.execute("INSERT OR IGNORE INTO enterprise_schema VALUES (1)").rowcount
            if seeded:
                self.db.executemany("INSERT OR IGNORE INTO departments VALUES (?)", ((name,) for name in DEPARTMENTS))

    def log(self, event, actor=None, subject=None):
        self.db.execute("INSERT INTO security_events(created,event,actor,subject) VALUES (?,?,?,?)",
                        (int(time.time()), event, actor, subject))

    def by_name(self, name):
        return self.db.execute("SELECT accounts.*, users.public_key FROM accounts JOIN users USING(name) WHERE name=?",
                               (name,)).fetchone()

    def by_email(self, address):
        return self.db.execute("SELECT * FROM accounts WHERE email=?", (address,)).fetchone()

    def profile(self, row):
        result = {field: row[field] for field in ("name", "email", "first", "last", "department", "title", "role", "status",
                                                    "avatar", "last_seen")}
        result["state"] = account_state(row)
        return result

    def departments(self):
        return [row[0] for row in self.db.execute("SELECT name FROM departments ORDER BY name")]

    def invite(self, address, issuer=None, bootstrap=False):
        now = int(time.time())
        with self.db:
            if bootstrap and (self.db.execute("SELECT 1 FROM accounts WHERE role='admin'").fetchone() or
                              self.db.execute("SELECT 1 FROM invitations WHERE role='admin' AND expires>?", (now,)).fetchone()):
                raise AccountError("An administrator or an active bootstrap invitation already exists.", 409)
            if self.by_email(address):
                raise AccountError("This address already has an account.", 409)
            token = secrets.token_urlsafe(32)
            self.db.execute("DELETE FROM invitations WHERE expires<=? OR (email=? AND role=?)",
                            (now, address, "admin" if bootstrap else "employee"))
            self.db.execute("INSERT INTO invitations VALUES (?,?,?,?,?)",
                            (digest(token), address, "admin" if bootstrap else "employee", now + 86400, issuer))
            self.log("invitation_created", issuer)
        return token

    def create(self, profile, password_hash, public, invite, *, register_identity=None, employee_invites_only=False):
        name = "u_" + uuid4().hex[:22]
        address = profile["email"]
        now = int(time.time())
        with self.db:
            if self.by_email(address):
                raise AccountError("This email address already has an account.", 409)
            if profile["department"] and profile["department"] not in self.departments():
                raise AccountError("Choose an existing department.")
            invitation = None
            if invite:
                invitation = self.db.execute("SELECT * FROM invitations WHERE digest=? AND expires>? AND email=?",
                                             (digest(invite), now, address)).fetchone()
                if not invitation or (employee_invites_only and invitation["role"] != "employee"):
                    raise AccountError("The invitation is invalid for this address or has expired.")
            role = invitation["role"] if invitation else "employee"
            self.db.execute("INSERT INTO users VALUES (?,?,?,?)", (name, b"", b"", public))
            self.db.execute("""INSERT INTO accounts(name,email,first,last,department,title,password,role,approved,avatar,created)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)""", (name, address, profile["first"], profile["last"], profile["department"] or None,
                profile["title"], password_hash, role, bool(invitation), profile["avatar"], now))
            if register_identity is not None:
                register_identity(name)
            if invitation:
                self.db.execute("DELETE FROM invitations WHERE digest=?", (digest(invite),))
            self.log("account_registered", name)
            return name, self.issue(name, "enrollment", 86400)

    def approve_local(self, address, administrator=False):
        with self.db:
            row = self.by_email(address)
            if not row or row["disabled"]:
                raise AccountError("An enabled account for this address was not found.")
            if administrator:
                result = self.db.execute("""UPDATE accounts SET role='admin',approved=1 WHERE name=?
                    AND NOT EXISTS(SELECT 1 FROM accounts WHERE role='admin' AND name!=?)""", (row["name"], row["name"]))
                if not result.rowcount:
                    raise AccountError("An administrator already exists. Use that account to manage roles.")
                self.db.execute("DELETE FROM invitations WHERE role='admin'")
            else:
                self.db.execute("UPDATE accounts SET approved=1 WHERE name=?", (row["name"],))
            self.log("membership_approved_by_operator", None, row["name"])

    def issue(self, name, kind, lifetime, replace=False, throttle=0):
        now = int(time.time())
        if throttle:
            recent = self.db.execute("SELECT max(created) FROM account_tokens WHERE name=? AND kind=?",
                                     (name, kind)).fetchone()[0]
            if recent is not None and now - recent < throttle:
                raise AccountError(f"Try again in {throttle - (now - recent)} seconds.", 429)
        self.db.execute("DELETE FROM account_tokens WHERE expires<=?", (now,))
        if replace:
            self.db.execute("DELETE FROM account_tokens WHERE name=? AND kind=?", (name, kind))
        token = secrets.token_urlsafe(32)
        self.db.execute("INSERT INTO account_tokens VALUES (?,?,?,?,?)", (digest(token), name, kind, now, now + lifetime))
        return token

    def token(self, raw, kind):
        return self.db.execute("SELECT * FROM account_tokens WHERE digest=? AND kind=? AND expires>?",
                               (digest(raw), kind, int(time.time()))).fetchone()

    def require(self, raw, kind="session", admin=False):
        record = self.token(raw, kind)
        row = self.by_name(record["name"]) if record else None
        if row is None or (kind != "enrollment" and account_state(row) != "active") or row["disabled"]:
            raise AccountError("Your session has expired. Sign in again.", 401)
        if admin and row["role"] != "admin":
            raise AccountError("Administrator access is required.", 403)
        return row

    def verify_email(self, name):
        self.db.execute("UPDATE accounts SET verified=1 WHERE name=?", (name,))
        self.db.execute("DELETE FROM account_tokens WHERE name=? AND kind='verify'", (name,))
        self.log("email_verified", name)

    def redeem(self, raw, kind, verifier=None):
        with self.db:
            token = self.token(raw, kind)
            row = self.by_name(token["name"]) if token else None
            if row is None or row["disabled"]:
                raise AccountError("The link is invalid, expired, or already used.", 410)
            name = row["name"]
            if kind == "verify":
                if row["verified"]:
                    raise AccountError("The link is invalid, expired, or already used.", 410)
                self.verify_email(name)
            elif kind == "reset":
                self.db.execute("UPDATE accounts SET password=? WHERE name=?", (verifier, name))
                self.db.execute("DELETE FROM account_tokens WHERE name=? AND kind IN ('reset','session','ticket')", (name,))
                self.log("password_reset", name)

    def authenticate_relay(self, token, kind, challenge, proof):
        if kind not in ("ticket", "session"):
            raise AccountError("Invalid session credential.", 401)
        with self.db:
            row = self.require(token, kind)
            key = crypto.public_key(row["public_key"])
            crypto.verify_auth("enterprise", row["name"], challenge, key, proof)
            if kind == "ticket":
                self.db.execute("DELETE FROM account_tokens WHERE digest=?", (digest(token),))
                token = self.issue(row["name"], "session", SESSION_TTL)
            self.log("device_connected", row["name"])
            return row["name"], key, token, self.profile(row)

    def revoke(self, token):
        with self.db:
            self.db.execute("DELETE FROM account_tokens WHERE digest=? AND kind='session'", (digest(token),))

    def active(self, name):
        row = self.by_name(name)
        return row is not None and account_state(row) == "active"
