"""Private LAN certificate provisioning and verified TLS contexts."""

import hashlib
import ipaddress
import os
import re
import ssl
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit


def endpoint(value):
    try:
        parsed = urlsplit(value)
        port = parsed.port if parsed.port is not None else 8765
        if (parsed.scheme != "wss" or not parsed.hostname or parsed.path not in ("", "/")
                or parsed.username is not None or parsed.query or parsed.fragment or not 1 <= port <= 65535):
            raise ValueError
        host = parsed.hostname
        if ":" in host:
            host = f"[{ipaddress.IPv6Address(host)}]"
        elif not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", host):
            raise ValueError
    except ValueError as exc:
        raise ValueError("Enter a WSS server URL such as wss://192.168.1.20:8765.") from exc
    return f"wss://{host}:{port}/"


def client_tls(ca_file):
    pem = Path(ca_file).read_text(encoding="ascii")
    if not re.fullmatch(r"\s*-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----\s*", pem):
        raise ValueError("Select the single CA certificate supplied by the server operator.")
    der = ssl.PEM_cert_to_DER_cert(pem.strip())
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.hostname_checks_common_name = False
    context.load_verify_locations(cadata=pem)
    return context, hashlib.sha256(der).hexdigest()


def server_tls(cert_file, key_file):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(str(cert_file), str(key_file))
    return context


def provision(directory, hosts):
    # Kept off the client import path. Only the server needs certificate issuance.
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    directory = Path(directory)
    names = {"localhost", "127.0.0.1", *hosts}
    san = []
    for name in sorted(names):
        try:
            san.append(x509.IPAddress(ipaddress.ip_address(name)))
        except ValueError:
            if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}", name):
                raise ValueError(f"Invalid certificate name: {name}") from None
            san.append(x509.DNSName(name.lower()))

    paths = [directory / name for name in ("ca.pem", "server.pem", "server-key.pem")]
    if any(path.exists() for path in paths):
        raise FileExistsError("TLS files already exist. Choose a new certificate directory.")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    now = datetime.now(UTC)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SecureConnect LAN CA")])
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SecureConnect Server")])

    def builder(subject, key, days):
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(ca_name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=days))
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False))

    ca = (builder(ca_name, ca_key, 825)
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, None, None), critical=True)
          .sign(ca_key, hashes.SHA256()))
    leaf = (builder(leaf_name, leaf_key, 825)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, None, None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName(san), critical=False)
            .sign(ca_key, hashes.SHA256()))

    pem = serialization.Encoding.PEM
    payloads = [ca.public_bytes(pem), leaf.public_bytes(pem), leaf_key.private_bytes(
        pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )]
    written = []
    try:
        for path, payload in zip(paths, payloads, strict=True):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            written.append(path)
            with os.fdopen(fd, "wb") as file:
                file.write(payload)
    except OSError:
        for path in written:
            path.unlink(missing_ok=True)
        raise
    return paths[0]
