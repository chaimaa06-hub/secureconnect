"""Enterprise deployment profile, shared by Windows clients and the relay operator."""

import json
import ipaddress
import os
import ssl
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from .tls import client_tls, endpoint


def https_origin(value):
    parsed = urlsplit(value)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.path not in ("", "/") or parsed.query or parsed.fragment or parsed.port == 0):
        raise ValueError("The enterprise API needs an HTTPS origin.")
    return value.rstrip("/")


def web_origin(default):
    """Resolve email links and WebSocket origins from deployment settings, never a Host header."""
    explicit = os.getenv("PUBLIC_BASE_URL", "auto").strip()
    domain = os.getenv("SC_WEB_DOMAIN", "").strip()
    mode = os.getenv("SECURECONNECT_WEB_MODE", "auto").strip().lower()
    if mode not in ("auto", "local", "public"):
        raise ValueError("SECURECONNECT_WEB_MODE must be auto, local, or public.")
    configured = explicit if explicit.lower() not in ("", "auto") else ""
    host = urlsplit(configured).hostname
    local_hosts = {"localhost", "127.0.0.1", "::1"}
    public = mode == "public" or (mode == "auto" and bool(domain))
    if public:
        value = configured if host and host not in local_hosts else f"https://{domain}" if domain else ""
        if not value:
            raise ValueError("Set SC_WEB_DOMAIN or a public HTTPS PUBLIC_BASE_URL for external verification links.")
        value = https_origin(value)
        hostname = urlsplit(value).hostname.rstrip(".")
        try:
            address = ipaddress.ip_address(hostname)
        except ValueError:
            address = None
        if hostname == "localhost" or hostname.endswith((".localhost", ".local")) or (address and not address.is_global):
            raise ValueError("The web deployment needs a publicly reachable HTTPS hostname.")
        if domain and urlsplit(https_origin(f"https://{domain}")).netloc.lower() != urlsplit(value).netloc.lower():
            raise ValueError("SC_WEB_DOMAIN and PUBLIC_BASE_URL must identify the same public HTTPS origin.")
        return value
    value = configured or default
    parsed = urlsplit(value)
    if (parsed.scheme == "http" and parsed.hostname in local_hosts and parsed.username is None and not parsed.path.strip("/")
            and not parsed.query and not parsed.fragment and parsed.port != 0):
        return value.rstrip("/")
    return https_origin(value)


@dataclass(frozen=True)
class Deployment:
    api: str
    relay: str
    certificate: str

    @classmethod
    def load(cls, path):
        path = Path(path)
        if not path.is_file() and path == Path("deployment.json"):
            return cls("https://localhost:8443", "wss://localhost:8865/", "server-data/tls/ca.pem")
        value = json.loads(path.read_text(encoding="utf-8-sig"))
        ca = value.get("ca", "")
        return cls(https_origin(value["api"]), endpoint(value["relay"]), str(path.parent / ca) if ca else "")

    def trust(self):
        if self.certificate:
            return client_tls(self.certificate)
        return ssl.create_default_context(), self.api

    def https_trust(self):
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.hostname_checks_common_name = False
        if self.certificate:
            context.load_verify_locations(cafile=self.certificate)
        return context


@dataclass(frozen=True)
class MailSettings:
    host: str
    port: int
    username: str
    password: str
    sender: str
    public_url: str
    support: str
    sender_name: str = "SecureConnect Enterprise"
    starttls: bool | None = None
    provider: str = "smtp"
    resend_key: str = ""

    @classmethod
    def load(cls, *, default_base_url="https://localhost:8443", allow_local_http=False):
        from dotenv import load_dotenv

        load_dotenv(Path(os.getenv("SECURECONNECT_ENV_FILE", ".env")), interpolate=False)
        raw_starttls = os.getenv("SMTP_STARTTLS")
        if raw_starttls is not None and raw_starttls.lower() not in ("true", "false", "1", "0"):
            raise ValueError("SMTP_STARTTLS must be true or false.")
        configured_base = os.getenv("PUBLIC_BASE_URL", default_base_url).strip()
        base_url = (web_origin(default_base_url) if allow_local_http else
                    https_origin(default_base_url if configured_base.lower() in ("", "auto") else configured_base))
        provider = os.getenv("EMAIL_PROVIDER", "smtp").lower()
        if provider not in ("smtp", "resend"):
            raise ValueError("EMAIL_PROVIDER must be smtp or resend.")
        host = os.getenv("SMTP_HOST", "").strip()
        username = os.getenv("SMTP_USERNAME", "").strip()
        password = os.getenv("SMTP_PASSWORD", "")
        sender = os.getenv("SMTP_FROM_EMAIL", "").strip()
        gmail = provider == "smtp" and host.lower() == "smtp.gmail.com"
        if gmail:
            password = "".join(password.split())
            sender = sender or username
        return cls(host, int(os.getenv("SMTP_PORT", "587" if gmail else "465")), username, password, sender,
                   base_url, os.getenv("SUPPORT_EMAIL", ""), os.getenv("SMTP_FROM_NAME", "SecureConnect Enterprise"),
                   None if raw_starttls is None else raw_starttls.lower() in ("true", "1"), provider, os.getenv("RESEND_API_KEY", ""))

    @property
    def configured(self):
        if self.provider == "resend":
            return bool(self.resend_key and self.sender)
        if self.host.lower() == "smtp.gmail.com":
            return bool(self.username and self.password and self.sender)
        return bool(self.host and self.sender and (not self.username or self.password))

    @property
    def uses_starttls(self):
        return self.starttls if self.starttls is not None else self.port != 465
