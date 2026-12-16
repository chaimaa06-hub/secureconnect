import sqlite3
import time
from contextlib import closing

from Crypto.Cipher import AES
from Crypto.Hash import CMAC
import pytest
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from secureconnect import crypto, protocol as wire
from secureconnect.accounts import Accounts, MAIL_TTL
from secureconnect.enterprise_config import MailSettings
from secureconnect.security_lab import SCENARIOS, benchmark, simulate
from secureconnect.web_app import create_app


ORIGIN = "http://localhost:3000"
PASSWORD = "quiet meadow silver passphrase 84"


def test_tunnel_preserves_local_browser_origin(tmp_path):
    public = "https://chat.example.test"
    app = create_app(tmp_path / "tunnel.sqlite3", MailSettings("", 587, "", "", "", public, ""), local_port=3000)
    with TestClient(app, base_url=ORIGIN) as client:
        assert client.get("/api/health").status_code == 200
        assert client.get(f"{public}/api/health").status_code == 200
        for origin in (ORIGIN, public):
            endpoint = origin.replace("http", "ws", 1) + "/ws"
            with client.websocket_connect(endpoint, headers={"origin": origin}) as stream:
                assert stream.receive_json()["type"] == "hello"
        with pytest.raises(WebSocketDisconnect), client.websocket_connect(
                "wss://chat.example.test/ws", headers={"origin": "https://untrusted.example.test"}):
            pass


def test_web_auth_gates_origin_and_one_use_tokens(tmp_path, identities):
    path = tmp_path / "auth.sqlite3"
    application = create_app(path, MailSettings("", 587, "", "", "", ORIGIN, ""))
    with TestClient(application, base_url=ORIGIN) as client, closing(sqlite3.connect(path)) as db:
        raw = {"email": "alice@example.test", "first": "Alice", "last": "Martin", "department": "Engineering", "title": "Engineer",
               "password": PASSWORD, "invite": "", "avatar": "", "public_key": wire.encode(crypto.public_bytes(identities["alice"])),
               "signing_key": wire.encode(crypto.public_bytes(identities["bob"]))}
        assert client.post("/api/register", json={**raw, "email": "not an email"}).status_code == 400
        assert client.post("/api/register", json={**raw, "password": "weak"}).status_code == 400
        assert client.post("/api/register", json={**raw, "signing_key": raw["public_key"]}).status_code == 400
        inserted = client.post("/api/register", json=raw)
        assert inserted.status_code == 201
        assert inserted.json()["sent"] is False
        request_code = {"enrollment": inserted.json()["enrollment"]}
        for _ in range(12):
            assert client.post("/api/resend", json=request_code).status_code == 503
        assert client.post("/api/resend", json=request_code).status_code == 429
        assert client.post("/api/register", json=raw).status_code == 409
        creds = {"email": raw["email"], "password": PASSWORD}
        assert client.post("/api/login", json={**creds, "password": "incorrect password 2345"}).status_code == 401
        assert client.post("/api/login", json=creds).json()["state"] == "unverified"
        db.row_factory = sqlite3.Row
        accounts = Accounts(db)
        name = accounts.by_email(raw["email"])["name"]
        with accounts.db:
            expired = accounts.issue(name, "verify", -1)
        assert client.get("/verify", params={"token": expired}).status_code == 410
        with accounts.db:
            token = accounts.issue(name, "verify", MAIL_TTL)
        assert client.get("/verify", params={"token": token}).status_code == 200
        assert client.post("/verify", data={"token": token}).status_code == 200
        assert client.post("/verify", data={"token": token}).status_code == 410
        assert client.post("/api/login", json=creds).json()["state"] == "pending"
        accounts.approve_local(raw["email"])
        ticket = client.post("/api/login", json=creds).json()["ticket"]
        endpoint = "ws://localhost:3000/ws"
        with pytest.raises(WebSocketDisconnect), client.websocket_connect(endpoint, headers={"origin": "https://untrusted.test"}):
            pass
        with client.websocket_connect(endpoint, headers={"origin": ORIGIN}) as stream:
            hello = stream.receive_json()
            proof = crypto.sign_auth("enterprise", name, wire.decode(hello["challenge"], 32), identities["bob"])
            stream.send_json({"type": "enterprise", "token": ticket, "credential": "ticket", "proof": wire.encode(proof)})
            ready = stream.receive_json()
            assert ready["type"] == "ready"
            bearer = {"Authorization": f"Bearer {ready['session']}"}
            assert client.get("/api/profile", headers=bearer).status_code == 200
            assert client.get("/api/admin", headers=bearer).status_code == 403
            assert client.post("/api/lab/scenario", headers=bearer, json={"scenario": "cmac"}).status_code == 403
        with accounts.db:
            accounts.db.execute("UPDATE accounts SET disabled=1 WHERE name=?", (name,))
        assert client.get("/api/profile", headers=bearer).status_code == 401


@pytest.mark.parametrize("scenario", tuple(SCENARIOS))
def test_lab_reports_observed_cryptographic_results(scenario):
    result = simulate(scenario)
    assert result["elapsed_ms"] > 0 and result["events"]
    expected = "Protection unavailable" if scenario == "plaintext" else "Attack blocked" if scenario in {"encrypted", "replay", "substitution"} else "Attack detected"
    assert result["status"] == expected
    if scenario == "plaintext":
        assert bytes.fromhex(result["fixture"]).decode() == result["message"]


def test_lab_cmac_vector_and_benchmarks_are_measured():
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    assert CMAC.new(key, ciphermod=AES).hexdigest() == "bb1d6929e95937287fa37d129b756746"
    start = time.perf_counter()
    rows = benchmark(sizes=(1024,), repetitions=2)
    assert time.perf_counter() > start
    assert {row["algorithm"] for row in rows} == {"AES-128-GCM", "AES-192-GCM", "AES-256-GCM", "AES-256-CMAC",
                                                   "RSA-2048-PSS", "RSA-3072-PSS", "RSA-4096-PSS"}
    assert all(row["mean_ms"] > 0 and row["stdev_ms"] >= 0 for row in rows)
