import asyncio

from aiohttp.test_utils import TestClient, TestServer

from secureconnect import crypto, protocol as wire
from secureconnect.accounts import Accounts, account_state
from secureconnect.enterprise_api import EnterpriseAPI, SMTPDelivery
from secureconnect.enterprise_config import MailSettings
from secureconnect.storage import RelayStore


def test_signup_reports_missing_smtp_and_preserves_verification_gate(tmp_path, identities):
    async def check():
        store = RelayStore(tmp_path / "accounts.sqlite3")
        accounts = Accounts(store.db)

        async def revoke(*_):
            return None

        mail = SMTPDelivery(MailSettings("", 465, "", "", "", "https://localhost:8443", ""))
        api = EnterpriseAPI(accounts, mail, lambda _: True, lambda _: False, revoke, lambda: None)
        key = wire.encode(crypto.public_bytes(identities["alice"]))
        valid = {"full_name": "Alice Martin", "email": "alice@example.test", "password": "orange bloom forest dusk 22", "public_key": key}
        try:
            async with TestClient(TestServer(api.application())) as client:
                for invalid in ({**valid, "email": "invalid address"}, {**valid, "password": "123456789012"}):
                    async with client.post("/api/register", json=invalid) as response:
                        assert response.status == 400
                async with client.post("/api/register", json=valid) as response:
                    assert response.status == 201
                    result = await response.json()
                    assert result["sent"] is False and "SMTP has not been configured" in result["error"]
                assert account_state(accounts.by_email(valid["email"])) == "unverified"
                accounts.approve_local(valid["email"], administrator=True)
                assert account_state(accounts.by_email(valid["email"])) == "unverified"
                async with client.post("/api/resend", json={"enrollment": result["enrollment"]}) as response:
                    assert response.status == 503
                async with client.post("/api/register", json=valid) as response:
                    assert response.status == 409
                async with client.post("/api/login", json={"email": valid["email"], "password": valid["password"]}) as response:
                    assert (await response.json())["state"] == "unverified"
                async with client.post("/api/enrollment", json={"enrollment": result["enrollment"]}) as response:
                    assert response.status == 200
        finally:
            store.close()

    asyncio.run(check())
