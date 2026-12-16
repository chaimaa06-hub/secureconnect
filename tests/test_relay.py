import asyncio
import sqlite3
import ssl
from contextlib import asynccontextmanager

import pytest
from websockets.asyncio.client import connect

from secureconnect import crypto, protocol as wire
from secureconnect.client import Channel, Denied, DesktopSession, Login, RemoteError, authenticate
from secureconnect.server import Relay
from secureconnect.storage import RelayStore
from secureconnect.tls import client_tls, provision, server_tls

ACCOUNT = "example account passphrase"
VAULT = "example local vault passphrase"


@asynccontextmanager
async def relay(tmp, certificates, host, port=0):
    store = RelayStore(tmp / "relay.sqlite3")
    try:
        tls = server_tls(certificates / "server.pem", certificates / "server-key.pem")
        async with await Relay(store).serve(host, port, tls) as server:
            yield server.sockets[0].getsockname()[1]
    finally:
        store.close()


@asynccontextmanager
async def authenticated(url, tls, name, key, register=False, password=ACCOUNT):
    async with connect(url, ssl=tls, proxy=None) as socket:
        await authenticate(socket, name, password, key, register)
        channel = Channel(socket)
        try:
            yield channel
        finally:
            await channel.close()


def test_verified_tls_required(tmp_path, certificates, relay_host):
    async def check():
        other = provision(tmp_path / "untrusted", [relay_host])
        wrong_ca, _ = client_tls(other)
        right_ca, _ = client_tls(certificates / "ca.pem")
        async with relay(tmp_path, certificates, relay_host) as port:
            url = f"wss://{relay_host}:{port}/"
            with pytest.raises(ssl.SSLCertVerificationError):
                await connect(url, ssl=wrong_ca, proxy=None)
            with pytest.raises(ssl.SSLCertVerificationError):
                await connect(url, ssl=right_ca, server_hostname="other-host.invalid", proxy=None)
            async with connect(url, ssl=right_ca, proxy=None) as socket:
                assert wire.parse(await socket.recv())["v"] == wire.VERSION

    asyncio.run(check())


def test_relay_ciphertext_routing_replays_pagination_and_invalid_keys(tmp_path, certificates, relay_host, identities):
    async def check():
        password = ACCOUNT
        alice, bob, charlie = (identities[name] for name in ("alice", "bob", "charlie"))
        tls, _ = client_tls(certificates / "ca.pem")
        marker = "sensitive message 1ddbedd0-042e-4ed5-a8db-5e76f14e463f"
        async with relay(tmp_path, certificates, relay_host) as port:
            url = f"wss://{relay_host}:{port}/"
            async with connect(url, ssl=tls, proxy=None) as socket:
                hello = wire.parse(await socket.recv())
                challenge = wire.decode(hello["challenge"], 32)
                invalid = {"type": "register", "name": "invalid", "password": password,
                           "public_key": wire.encode(b"bad-public-key"),
                           "proof": wire.encode(crypto.sign_auth("register", "invalid", challenge, alice))}
                await socket.send(wire.canonical(invalid).decode("ascii"))
                assert wire.parse(await socket.recv())["type"] == "denied"
            async with authenticated(url, tls, "alice", alice, register=True) as a:
                async with authenticated(url, tls, "bob", bob, register=True):
                    result = await a.request("directory", after="")
                    assert [user["online"] for user in result["users"] if user["name"] == "bob"] == [True]
                async with authenticated(url, tls, "charlie", charlie, register=True) as c:
                    assert (await c.request("sync", after=0))["items"] == []
                    assert [user["online"] for user in (await a.request("directory", after=""))["users"]
                            if user["name"] == "bob"] == [False]
                    value = crypto.seal(marker, "alice", "bob", alice, bob.public_key())
                    first = await a.request("send", envelope=value)
                    assert first == await a.request("send", envelope=value)
                    assert (await c.request("sync", after=0))["items"] == []
                    with pytest.raises(RemoteError, match="Sender"):
                        await c.request("send", envelope=value)
                    with pytest.raises(RemoteError, match="signature"):
                        await a.request("send", envelope={**value, "tag": wire.encode(bytes(16))})
                    wrong = crypto.seal(marker, "alice", "bob", alice, charlie.public_key())
                    with pytest.raises(RemoteError, match="fingerprints"):
                        await a.request("send", envelope=wrong)
                    for number in range(wire.PAGE_SIZE):
                        extra = crypto.seal(f"page entry {number}", "alice", "bob", alice, bob.public_key())
                        await a.request("send", envelope=extra)

            with pytest.raises(Denied):
                async with authenticated(url, tls, "bob", charlie):
                    pytest.fail("A key substitution authenticated")
            with pytest.raises(Denied):
                async with authenticated(url, tls, "bob", bob, password="incorrect account password"):
                    pytest.fail("A wrong password authenticated")
            async with authenticated(url, tls, "bob", bob) as b:
                page = await b.request("sync", after=0)
                assert page["more"] and len(page["items"]) == wire.PAGE_SIZE
                item = page["items"][0]
                assert item["envelope"] == value and marker.encode() not in wire.canonical(item)
                assert crypto.open_message(item["envelope"], "bob", "alice", bob, alice.public_key()) == marker
                last = await b.request("sync", after=page["items"][-1]["seq"])
                assert not last["more"] and len(last["items"]) == 1

            with sqlite3.connect(tmp_path / "relay.sqlite3") as db:
                assert db.execute("SELECT count(*) FROM messages").fetchone()[0] == wire.PAGE_SIZE + 1
                assert db.execute("SELECT envelope FROM messages WHERE id = ?", (value["id"],)).fetchone()[0] == wire.canonical(value)
                for _, salt, verifier, public in db.execute("SELECT * FROM users"):
                    assert len(salt) == 16 and len(verifier) == 64 and verifier != ACCOUNT.encode()
                    assert not crypto.public_key(public).has_private()
        assert marker.encode() not in (tmp_path / "relay.sqlite3").read_bytes()
        assert alice.export_key(format="DER") not in (tmp_path / "relay.sqlite3").read_bytes()

    asyncio.run(check())


class ClientProbe:
    def __init__(self, url, ca, name, path, register=True):
        self.events = []
        login = Login(url, str(ca), name, ACCOUNT, VAULT, register)
        self.session = DesktopSession(login, path, lambda kind, value: self.events.append((kind, value)))
        self.task = asyncio.create_task(self.session.run())

    async def wait(self, kind, condition):
        async with asyncio.timeout(25):
            while True:
                if self.task.done():
                    self.task.result()
                for event, value in reversed(self.events):
                    if event == kind and condition(value):
                        return value
                await asyncio.sleep(0.03)

    async def close(self):
        self.task.cancel()
        await asyncio.gather(self.task, return_exceptions=True)


def test_desktop_session_pins_reconnect_and_offline_history(tmp_path, certificates, relay_host):
    async def check():
        bob = None
        marker = "👋 Live message that is never cached as plaintext"
        response = "Message queued at the relay while Alice is offline"
        ca = certificates / "ca.pem"
        try:
            async with relay(tmp_path, certificates, relay_host) as port:
                url = f"wss://{relay_host}:{port}/"
                alice = ClientProbe(url, ca, "alice", tmp_path / "alice")
                try:
                    a = await alice.wait("state", lambda value: value["state"] == "online")
                    bob = ClientProbe(url, ca, "bob", tmp_path / "bob")
                    b = await bob.wait("state", lambda value: value["state"] == "online")
                    await alice.wait("directory", lambda value: any(contact["name"] == "bob" for contact in value))
                    alice.session.submit("select", "bob")
                    bob.session.submit("select", "alice")
                    alice.session.submit("send", "bob", marker)
                    await alice.wait("error", lambda value: "Verify" in value)
                    alice.session.submit("verify", "bob", "0" * 64)
                    await alice.wait("error", lambda value: "does not match" in value)
                    alice.session.submit("verify", "bob", b["fingerprint"])
                    await alice.wait("directory", lambda value: any(contact["trust"] == "verified" for contact in value))
                    alice.session.submit("send", "bob", marker)
                    await alice.wait("conversation", lambda v: any(m["status"] == "stored" for m in v["messages"]))
                    assert not any(marker in str(value) for kind, value in bob.events if kind == "conversation")
                    bob.session.submit("verify", "alice", a["fingerprint"])
                    await bob.wait("conversation", lambda v: any(m["text"] == marker for m in v["messages"]))
                finally:
                    await alice.close()
                # The authenticated directory records Alice offline while Bob can still use her pinned key.
                await bob.wait("directory", lambda v: any(not entry["online"] for entry in v))
                bob.session.submit("send", "alice", response)
                await bob.wait("conversation", lambda v: any(m["text"] == response and m["status"] == "stored"
                                                              for m in v["messages"]))
            await bob.wait("state", lambda v: v["state"] == "reconnecting")
            bob.events.clear()
            async with relay(tmp_path, certificates, relay_host, port):
                await bob.wait("state", lambda v: v["state"] == "online")
                alice = ClientProbe(url, ca, "alice", tmp_path / "alice", register=False)
                try:
                    await alice.wait("state", lambda v: v["state"] == "online")
                    alice.session.submit("select", "bob")
                    view = await alice.wait("conversation", lambda v: any(m["text"] == response for m in v["messages"]))
                    assert [entry["text"] for entry in view["messages"]] == [marker, response]
                finally:
                    await alice.close()
        finally:
            if bob:
                await bob.close()
        for path in (tmp_path / "alice").rglob("*.sqlite3*"):
            assert marker.encode() not in path.read_bytes() and response.encode() not in path.read_bytes()

    asyncio.run(check())
