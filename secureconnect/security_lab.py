"""Offline cryptography demonstrations using only generated, synthetic data."""

import csv
import hashlib
import statistics
import time

from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Hash import CMAC
from Crypto.Signature import pss

SCENARIOS = {
    "plaintext": ("Plaintext observation", "The network fixture contains the original bytes, so the observer can read them."),
    "encrypted": ("Encrypted observation", "The observer receives ciphertext, nonce, and authentication tag. The AES key stays with the endpoints."),
    "tampered": ("Altered message", "The recipient checks the GCM authentication tag before accepting plaintext."),
    "wrong_key": ("Incorrect decryption key", "The GCM tag cannot validate under a different AES key."),
    "replay": ("Repeated message ID", "A persistent deduplication table can reject a second copy without depending on the sender’s clock."),
    "identity": ("Unexpected signing identity", "RSA-PSS verification uses the expected sender’s authenticated public key."),
    "substitution": ("Key fingerprint mismatch", "A key received from an untrusted directory must match the independently verified fingerprint."),
    "file": ("Altered file chunk", "An authenticated chunk fails validation before any bytes are published as a downloaded file."),
    "cmac": ("AES-CMAC and AES-GCM", "CMAC authenticates bytes while leaving them readable. GCM authenticates and encrypts the payload."),
}


def simulate(scenario):
    from .attachments import open_chunk, seal_chunk
    from .protocol import ProtocolError

    title, explanation = SCENARIOS[scenario]
    start = time.perf_counter()
    message = b"Synthetic fixture: Employee A confirms the project rehearsal."
    nonce, tag = b"", b""
    fixture = message
    status = "Protection unavailable"
    events = ["Employee A prepared a synthetic message."]
    if scenario == "plaintext":
        events.append("The observer copied the synthetic network bytes.")
        if fixture == message:
            events.append("Employee B and the observer recovered the same readable text.")
    elif scenario in ("encrypted", "tampered", "wrong_key"):
        key, nonce = get_random_bytes(32), get_random_bytes(12)
        fixture, tag = AES.new(key, AES.MODE_GCM, nonce=nonce).encrypt_and_digest(message)
        events.append("Employee A encrypted the fixture with AES-256-GCM.")
        if scenario == "encrypted":
            decoded = AES.new(key, AES.MODE_GCM, nonce=nonce).decrypt_and_verify(fixture, tag)
            if decoded == message and fixture != message:
                status = "Attack blocked"
                events.extend(["The observer received only the fixture’s ciphertext, nonce and tag.",
                               "Employee B authenticated and recovered the original fixture."])
        else:
            candidate = key if scenario == "tampered" else get_random_bytes(32)
            if scenario == "tampered":
                fixture = bytes([fixture[0] ^ 1]) + fixture[1:]
            events.append("The test harness changed one ciphertext bit." if scenario == "tampered" else
                          "The test harness provided an independently generated key.")
            try:
                AES.new(candidate, AES.MODE_GCM, nonce=nonce).decrypt_and_verify(fixture, tag)
            except ValueError:
                status = "Attack detected"
                events.append("Employee B rejected the fixture after GCM authentication failed.")
    elif scenario == "replay":
        import sqlite3
        from uuid import uuid4

        fixture = uuid4().bytes
        db = sqlite3.connect(":memory:")
        try:
            db.execute("CREATE TABLE receipts(id BLOB PRIMARY KEY)")
            first = db.execute("INSERT OR IGNORE INTO receipts VALUES (?)", (fixture,)).rowcount
            second = db.execute("INSERT OR IGNORE INTO receipts VALUES (?)", (fixture,)).rowcount
            if (first, second) == (1, 0):
                status = "Attack blocked"
                events.append("The receipt table accepted the first ID and rejected the duplicate.")
        finally:
            db.close()
    elif scenario in ("identity", "substitution"):
        expected, substitute = RSA.generate(2048), RSA.generate(2048)
        fixture = substitute.public_key().export_key(format="DER")
        if scenario == "identity":
            statement = SHA256.new(message)
            fixture = pss.new(substitute).sign(statement)
            try:
                pss.new(expected.public_key()).verify(statement, fixture)
            except ValueError:
                status = "Attack detected"
                events.append("The signature did not verify under Employee A’s expected key.")
        else:
            recorded = hashlib.sha256(expected.public_key().export_key(format="DER")).digest()
            received = hashlib.sha256(fixture).digest()
            if recorded != received:
                status = "Attack blocked"
                events.extend(["The baseline comparison without a verified fingerprint cannot establish identity.",
                               "The authenticated comparison rejected the unexpected fingerprint."])
    elif scenario == "file":
        from uuid import uuid4

        key, identifier = get_random_bytes(32), uuid4().hex
        fixture = seal_chunk(key, identifier, len(message), 0, message)
        fixture = bytes([fixture[0] ^ 1]) + fixture[1:]
        try:
            open_chunk(key, identifier, len(message), 0, fixture)
        except ProtocolError:
            status = "Attack detected"
            events.append("Chunk authentication failed. The altered file was rejected.")
    elif scenario == "cmac":
        key = get_random_bytes(32)
        tag = CMAC.new(key, message, ciphermod=AES).digest()
        nonce = get_random_bytes(12)
        gcm_key = get_random_bytes(32)
        ciphertext, gcm_tag = AES.new(gcm_key, AES.MODE_GCM, nonce=nonce).encrypt_and_digest(message)
        events.append("CMAC produced a tag; the original fixture remained readable.")
        events.append("GCM produced ciphertext and a separate authentication tag.")
        try:
            CMAC.new(key, message + b" ", ciphermod=AES).verify(tag)
        except ValueError:
            if AES.new(gcm_key, AES.MODE_GCM, nonce=nonce).decrypt_and_verify(ciphertext, gcm_tag) == message:
                status = "Attack detected"
                events.append("The changed fixture failed CMAC verification; the unchanged encrypted fixture passed GCM verification.")
        fixture = ciphertext
    return {"title": title, "status": status, "fixture": fixture.hex(" "), "message": message.decode(),
            "nonce": nonce.hex(), "tag": tag.hex(), "elapsed_ms": (time.perf_counter() - start) * 1000,
            "description": explanation, "events": events}


def benchmark(sizes=(1024, 100 * 1024, 1024**2, 10 * 1024**2, 50 * 1024**2), repetitions=3):
    if not 2 <= repetitions <= 10 or not sizes or any(not 1 <= size <= 50 * 1024**2 for size in sizes):
        raise ValueError("Choose 2–10 repetitions and fixture sizes through 50 MiB.")

    def summary(name, operation, size, protected, readings):
        avg = statistics.mean(readings)
        return {"algorithm": name, "operation": operation, "bytes": size, "protected_bytes": protected,
                "mean_ms": round(avg, 4), "median_ms": round(statistics.median(readings), 4),
                "stdev_ms": round(statistics.stdev(readings), 4),
                "mib_s": round(size / (1024**2) / (avg / 1000), 2) if size and avg else 0}

    results = []
    for size in sizes:
        data = b"S" * size
        for bits in (128, 192, 256):
            key = get_random_bytes(bits // 8)
            encrypt, decrypt = [], []
            for _ in range(repetitions):
                nonce = get_random_bytes(12)
                start = time.perf_counter()
                cipher, tag = AES.new(key, AES.MODE_GCM, nonce=nonce).encrypt_and_digest(data)
                sealed = time.perf_counter()
                plain = AES.new(key, AES.MODE_GCM, nonce=nonce).decrypt_and_verify(cipher, tag)
                opened = time.perf_counter()
                if plain != data:
                    raise ValueError("Benchmark round trip failed.")
                encrypt.append(1000 * (sealed - start))
                decrypt.append(1000 * (opened - sealed))
            results.extend((summary(f"AES-{bits}-GCM", "Encrypt", size, size + 28, encrypt),
                            summary(f"AES-{bits}-GCM", "Decrypt", size, size + 28, decrypt)))
        key = get_random_bytes(32)
        create, verify = [], []
        for _ in range(repetitions):
            start = time.perf_counter()
            tag = CMAC.new(key, data, ciphermod=AES).digest()
            created = time.perf_counter()
            CMAC.new(key, data, ciphermod=AES).verify(tag)
            verified = time.perf_counter()
            create.append(1000 * (created - start))
            verify.append(1000 * (verified - created))
        results.extend((summary("AES-256-CMAC", "Generate tag", size, size + 16, create),
                        summary("AES-256-CMAC", "Verify tag", size, size + 16, verify)))
    for bits in (2048, 3072, 4096):
        readings = {operation: [] for operation in ("Generate key", "Sign", "Verify")}
        statement = SHA256.new(b"SecureConnect synthetic performance fixture")
        for _ in range(repetitions):
            start = time.perf_counter()
            key = RSA.generate(bits)
            generated = time.perf_counter()
            signature = pss.new(key).sign(statement)
            signed = time.perf_counter()
            pss.new(key.public_key()).verify(statement, signature)
            verified = time.perf_counter()
            for operation, interval in zip(readings, (generated - start, signed - generated, verified - signed), strict=True):
                readings[operation].append(1000 * interval)
        results.extend(summary(f"RSA-{bits}-PSS", op, 0, bits // 8 if op == "Sign" else 0, values)
                       for op, values in readings.items())
    return results


def export_csv(path, rows):
    if not rows:
        raise ValueError("Run the benchmark before exporting.")
    with open(path, "w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
