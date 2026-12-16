from contextlib import closing, contextmanager
from threading import Event
from time import monotonic, sleep

import pytest
from Crypto.Signature import pss
from starlette.testclient import TestClient

from secureconnect import crypto, protocol as wire
from secureconnect.accounts import AccountError, HASHER, MAIL_TTL, digest
from secureconnect.admin_security import ADMIN_EMAIL_TTL, bootstrap_super_admin
from secureconnect.enterprise_config import MailSettings
from secureconnect.storage import RelayStore
from secureconnect.web_app import BROWSER_RECOVERY, WebAccounts, create_app, send_browser_recovery

ORIGIN = "http://localhost:3000"
PASSWORD = "gentle ocean book passphrase 58"


@contextmanager
def sign_in(client, person, signing_key):
    response = client.post("/api/login", json={"email": person["email"], "password": PASSWORD})
    assert response.status_code == 200, response.text
    assert response.json()["state"] == "active"
    with client.websocket_connect("ws://localhost:3000/ws", headers={"origin": ORIGIN}) as stream:
        challenge = wire.decode(stream.receive_json()["challenge"], 32)
        proof = crypto.sign_auth("enterprise", person["name"], challenge, signing_key)
        stream.send_json({"type": "enterprise", "credential": "ticket", "token": response.json()["ticket"],
                          "proof": wire.encode(proof)})
        ready = stream.receive_json()
        assert ready["type"] == "ready", ready
        yield stream, {"Authorization": "Bearer " + ready["session"]}, ready["profile"]


def call_relay(stream, action, **params):
    stream.send_json({"type": action, "rid": 1, **params})
    while True:
        result = stream.receive_json()
        if result["type"] != "changed":
            return result


def confirm_admin_email(client, headers, deliveries, email):
    assert client.get("/api/admin", headers=headers).status_code == 403
    request = client.post("/api/mfa/send-code", headers=headers, json={})
    assert request.status_code == 200, request.text
    recipient, code, minutes = deliveries.pop()
    assert recipient == email and minutes == ADMIN_EMAIL_TTL // 60
    assert len(code) == 6 and code.isdecimal() and code not in request.text
    verified = client.post("/api/mfa/verify", headers=headers, json={"code": code})
    assert verified.status_code == 200, verified.text


def test_administrator_code_is_bound_to_session_and_expires(tmp_path):
    store = RelayStore(tmp_path / "codes.sqlite3")
    try:
        accounts = WebAccounts(store.db)
        profile = {"email": "admin@example.test", "first": "Admin", "last": "Test",
                   "department": "", "title": "", "avatar": ""}
        name, _ = accounts.create(profile, "unused verifier", b"unused public key", "")
        with store.db:
            token = accounts.issue(name, "session", 900)
            other = accounts.issue(name, "session", 900)
            accounts.mfa.initialize(token)
            accounts.mfa.initialize(other)
        code, _ = accounts.mfa.issue_code(name, token)
        with pytest.raises(AccountError, match="expired"):
            accounts.mfa.verify(name, other, code)
        with pytest.raises(AccountError, match="Wait"):
            accounts.mfa.issue_code(name, token)
        with pytest.raises(AccountError, match="invalid"):
            accounts.mfa.verify(name, token, f"{(int(code) + 1) % 1_000_000:06d}")
        with store.db:
            store.db.execute("UPDATE admin_email_challenges SET expires=0 WHERE session_digest=?", (digest(token),))
            store.db.execute("UPDATE security_events SET created=created-61 WHERE event='admin_mfa_email_requested'")
        with pytest.raises(AccountError, match="expired"):
            accounts.mfa.verify(name, token, code)
        fresh, _ = accounts.mfa.issue_code(name, token)
        accounts.mfa.verify(name, token, fresh)
        assert accounts.mfa.passed(token)
        with pytest.raises(AccountError, match="already been used"):
            accounts.mfa.verify(name, token, fresh)
    finally:
        store.close()


def test_operator_recovery_replaces_only_the_verified_super_admin_keys(tmp_path, identities, monkeypatch):
    path = tmp_path / "browser-recovery.sqlite3"
    mail = MailSettings("localhost", 587, "fixture", "fixture", "smtp@example.test", "https://demo.example.test", "")
    app = create_app(path, mail)
    keys = [*identities.values(), crypto.new_identity(), crypto.new_identity()]
    old_encryption, old_signing, new_encryption, new_signing = keys[:4]
    address = "owner@example.test"
    deliveries = []
    password_hash = HASHER.hash(PASSWORD)
    with closing(RelayStore(path)) as store, TestClient(app, base_url=mail.public_url) as client:
        relay = app.state.api
        monkeypatch.setattr(relay, "limiter", lambda _key: True)
        monkeypatch.setattr(type(relay.mail), "send_browser_recovery",
                            lambda self, row, grant, minutes: deliveries.append((row["email"], grant)))
        monkeypatch.setattr(relay.mail, "send_admin_code",
                            lambda row, code, minutes: deliveries.append((row["email"], code, minutes)))
        accounts = WebAccounts(store.db)
        name, _ = accounts.create({"email": address, "first": "Owner", "last": "Test", "department": "",
                                   "title": "Administrator", "avatar": ""}, password_hash, crypto.public_bytes(old_encryption),
                                  "", register_identity=lambda name: accounts.db.execute(
                                      "INSERT INTO browser_identities VALUES (?,?)", (name, crypto.public_bytes(old_signing))))
        with accounts.db:
            accounts.verify_email(name)
        bootstrap_super_admin(accounts, address)
        send_browser_recovery(path, address, mail)
        recipient, grant = deliveries.pop()
        assert recipient == address

        def ticket():
            response = client.post("/api/login", json={"email": address, "password": PASSWORD})
            assert response.status_code == 200, response.text
            return response.json()["ticket"]

        request = {
            "ticket": ticket(), "grant": grant,
            "public_key": wire.encode(crypto.public_bytes(new_encryption)),
            "signing_key": wire.encode(crypto.public_bytes(new_signing)),
            "proof": wire.encode(crypto.sign_auth(BROWSER_RECOVERY, name, digest(grant), new_signing)),
        }
        assert client.post("/api/recover-browser", json={**request, "grant": "A" * 43}).status_code == 403
        assert client.post("/api/recover-browser", json={**request, "proof": wire.encode(bytes(wire.RSA_BYTES))}).status_code == 400
        assert client.post("/api/recover-browser", json=request).status_code == 200
        assert client.post("/api/recover-browser", json=request).status_code == 401
        assert client.post("/api/recover-browser", json={**request, "ticket": ticket()}).status_code == 200
        assert accounts.by_email(address)["password"] == password_hash
        assert accounts.role(accounts.by_email(address)) == "super_admin"
        assert accounts.signing_public(name) == crypto.public_bytes(new_signing)
        with client.websocket_connect("wss://demo.example.test/ws", headers={"origin": mail.public_url}) as stream:
            challenge = wire.decode(stream.receive_json()["challenge"], 32)
            stream.send_json({"type": "enterprise", "credential": "ticket", "token": ticket(),
                              "proof": wire.encode(crypto.sign_auth("enterprise", name, challenge, new_signing))})
            ready = stream.receive_json()
            assert ready["type"] == "ready"
            assert ready["profile"]["mfa_pending"]
            confirm_admin_email(client, {"Authorization": "Bearer " + ready["session"]}, deliveries, address)


def test_four_accounts_admin_boundaries_and_session_revocation(tmp_path, identities, monkeypatch):
    path = tmp_path / "admin.sqlite3"
    app = create_app(path, MailSettings("localhost", 587, "fixture", "fixture", "smtp@example.test", ORIGIN, ""))
    keys = [*identities.values(), crypto.new_identity()]
    password_hash = HASHER.hash(PASSWORD)
    with TestClient(app, base_url=ORIGIN) as client:
        # This test exercises four accounts from one address without waiting for the login quota to refill.
        monkeypatch.setattr(app.state.api, "limiter", lambda _key: True)
        deliveries = []
        monkeypatch.setattr(app.state.api.mail, "send_admin_code",
                            lambda row, code, minutes: deliveries.append((row["email"], code, minutes)))
        store = RelayStore(path)
        try:
            accounts = WebAccounts(store.db)
            people = []
            for index, role in enumerate(("owner", "manager", "employee", "applicant")):
                address = role + "@example.test"
                signing = crypto.public_bytes(keys[(index + 1) % len(keys)])
                name, _ = accounts.create({"email": address, "first": role, "last": "Test", "department": "Engineering",
                                           "title": "Employee", "avatar": ""}, password_hash, crypto.public_bytes(keys[index]), "",
                                          register_identity=lambda name: accounts.db.execute(
                                              "INSERT INTO browser_identities VALUES (?,?)", (name, signing)))
                people.append({"name": name, "email": address})
                with accounts.db:
                    token = accounts.issue(name, "verify", MAIL_TTL)
                assert client.post("/verify-email", data={"token": token}).status_code == 200
            root, manager, employee, applicant = people
            bootstrap_super_admin(accounts, root["email"])
            with pytest.raises(AccountError, match="already exists"):
                bootstrap_super_admin(accounts, manager["email"])
            accounts.approve_local(employee["email"])

            def change(headers, action, status=200, **data):
                response = client.post("/api/admin/action", headers=headers, json={"action": action, **data})
                assert response.status_code == status, response.text
                return response.json()

            with sign_in(client, root, keys[1]) as (root_ws, root_auth, root_profile):
                assert root_profile["role"] == "super_admin" and root_profile["mfa_pending"]
                assert call_relay(root_ws, "sync", after=0)["type"] == "error"
                confirm_admin_email(client, root_auth, deliveries, root["email"])
                assert client.get("/api/admin/summary", headers=root_auth).json()["pending"] == 2
                change(root_auth, "set_role", 403, name=root["name"], role="employee")
                change(root_auth, "approve", name=manager["name"])
                change(root_auth, "set_role", name=manager["name"], role="admin")
                change(root_auth, "department_add", value="Compliance")
                change(root_auth, "security_policy", invite_only=True)
                change(root_auth, "company", value="Test Organization")

                with sign_in(client, manager, keys[2]) as (_, manager_auth, manager_profile):
                    assert manager_profile["role"] == "admin" and manager_profile["mfa_pending"]
                    confirm_admin_email(client, manager_auth, deliveries, manager["email"])
                    change(manager_auth, "set_role", 403, name=employee["name"], role="admin")
                    change(manager_auth, "disable", 403, name=root["name"])
                    change(manager_auth, "company", 403, value="Unauthorized")
                    change(manager_auth, "security_policy", 403, invite_only=False)
                    change(manager_auth, "assign", name=employee["name"], value="Compliance")
                    change(manager_auth, "reject", name=applicant["name"])
                    assert client.post("/api/login", json={"email": applicant["email"], "password": PASSWORD}).json()["state"] == "rejected"
                    change(manager_auth, "enable", name=applicant["name"])
                    change(manager_auth, "approve", name=applicant["name"])
                    scenario = client.post("/api/lab/scenario", headers=manager_auth, json={"scenario": "cmac"})
                    assert scenario.status_code == 200, scenario.text
                    started, release = Event(), Event()
                    rows = [{"algorithm": "AES-256-GCM", "operation": "Encrypt", "bytes": 1024}]

                    def benchmark_fixture(sizes, repetitions):
                        assert sizes == (1024,) and repetitions == 2
                        started.set()
                        assert release.wait(timeout=10)
                        return rows

                    monkeypatch.setattr("secureconnect.security_lab.benchmark", benchmark_fixture)
                    benchmark_route = "/api/lab/benchmark"
                    parameters = {"sizes": [1024], "repetitions": 2}
                    background = {**parameters, "background": True}
                    running = {**parameters, "state": "running"}
                    try:
                        launch = client.post(benchmark_route, headers=manager_auth, json=background)
                        assert launch.status_code == 202 and launch.json() == running
                        assert started.wait(timeout=5)
                        assert client.get(benchmark_route, headers=manager_auth).json() == running
                        assert client.post(benchmark_route, headers=manager_auth, json=background).status_code == 202
                        assert client.get(benchmark_route, headers=root_auth).json() == {"state": "idle"}
                        assert client.post(benchmark_route, headers=root_auth, json=background).status_code == 429
                        assert client.post("/api/lab/scenario", headers=root_auth, json={"scenario": "encrypted"}).status_code == 200
                    finally:
                        release.set()
                    deadline = monotonic() + 5
                    status = client.get(benchmark_route, headers=manager_auth).json()
                    while status["state"] == "running" and monotonic() < deadline:
                        sleep(.05)
                        status = client.get(benchmark_route, headers=manager_auth).json()
                    assert status == {"state": "complete", "results": rows}
                    analytics = client.post(benchmark_route, headers=manager_auth, json=parameters)
                    assert analytics.status_code == 200 and analytics.json() == {"results": rows}

                    with sign_in(client, employee, keys[3]) as (employee_ws, employee_auth, profile):
                        assert profile["role"] == "employee" and profile["department"] == "Compliance"
                        assert client.get("/api/admin", headers=employee_auth).status_code == 403
                        assert client.post("/api/lab/scenario", headers=employee_auth, json={"scenario": "cmac"}).status_code == 403
                        assert client.post("/api/lab/benchmark", headers=employee_auth, json={}).status_code == 403
                        assert client.get("/api/lab/benchmark", headers=employee_auth).status_code == 403
                        change(employee_auth, "set_role", 403, name=employee["name"], role="super_admin")
                        with sign_in(client, applicant, keys[0]) as (applicant_ws, applicant_auth, profile):
                            assert profile["role"] == "employee"
                            plaintext = "Only the two employees can open this message."
                            envelope = crypto.seal(plaintext, employee["name"], applicant["name"], keys[2], keys[3])
                            envelope["signature"] = wire.encode(pss.new(keys[3]).sign(crypto._message_digest(envelope)))
                            assert call_relay(employee_ws, "send", envelope=envelope)["type"] == "result"
                            assert call_relay(applicant_ws, "sync", after=0)["result"]["items"][0]["envelope"] == envelope
                            assert call_relay(root_ws, "sync", after=0)["result"]["items"] == []
                            with pytest.raises(crypto.CryptoError):
                                crypto.open_message(envelope, root["name"], employee["name"], keys[0], keys[2])
                            dashboard = client.get("/api/admin", headers=root_auth).json()
                            assert dashboard["stats"]["messages"] == 1 and plaintext not in str(dashboard)
                            change(manager_auth, "revoke_sessions", name=applicant["name"])
                            assert client.get("/api/profile", headers=applicant_auth).status_code == 401
                        change(manager_auth, "disable", name=employee["name"])
                        assert client.get("/api/profile", headers=employee_auth).status_code == 401
                    change(manager_auth, "enable", name=employee["name"])
                    change(manager_auth, "delete", 409, name=applicant["name"], confirmation="wrong@example.test")
                    change(manager_auth, "delete", name=applicant["name"], confirmation=applicant["email"])
                    assert accounts.by_email(applicant["email"]) is None
                    assert len(store.history(applicant["name"], 0)) == 1

        finally:
            store.close()
