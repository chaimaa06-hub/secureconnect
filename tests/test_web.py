import base64
import json
import os
import re
import socketserver
import sqlite3
import subprocess
import sys
import threading
import time
from contextlib import closing
from hashlib import sha256
from pathlib import Path
from queue import Queue

import pytest
from Crypto.PublicKey import RSA

from secureconnect import crypto, protocol as wire
from secureconnect.accounts import Accounts
from secureconnect.admin_security import bootstrap_super_admin
from secureconnect.attachments import CHUNK, open_chunk
from secureconnect.tls import server_tls
from secureconnect.web_app import WebAccounts
from test_desktop import Mailbox, free_port, mail_link

playwright = pytest.importorskip("playwright.sync_api")
sync_playwright, expect = playwright.sync_playwright, playwright.expect

PROJECT = Path(__file__).resolve().parents[1]
PASSWORD = "plum forest passphrase 81"
PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+X2ioAAAAASUVORK5CYII=")
PDF = b"%PDF-1.1\n1 0 obj<< /Type /Catalog >>endobj\n%%EOF\n"
VIDEO_FIXTURE = bytes.fromhex("00000018667479706d703432000000006d70343269736f6d") + b"synthetic-mp4-transfer"


def settings():
    chrome = Path(os.environ.get("SECURECONNECT_CHROME_PATH", r"C:\Program Files\Google\Chrome\Application\chrome.exe"))
    if not chrome.is_file():
        pytest.skip("Set SECURECONNECT_CHROME_PATH to a supported Chromium browser.")
    if not (PROJECT / "web" / "dist" / "index.html").is_file():
        pytest.skip("Build the web client with npm run build before running the browser test.")
    return chrome


def start_relay(origin, port, database, certificates, smtp, log, *, delivery=True):
    username, password = getattr(smtp, "credentials", ("", ""))
    environment = {**os.environ, "SMTP_HOST": "localhost" if delivery else "", "SMTP_PORT": str(smtp.server_address[1]), "SMTP_STARTTLS": "true",
                   "SMTP_USERNAME": username if delivery else "", "SMTP_PASSWORD": password if delivery else "", "SMTP_FROM_EMAIL": "relay@example.test",
                   "PUBLIC_BASE_URL": origin, "SSL_CERT_FILE": str(certificates / "ca.pem"), "SMTP_FROM_NAME": "SecureConnect test",
                   "EMAIL_PROVIDER": "smtp", "RESEND_API_KEY": "", "SECURECONNECT_WEB_MODE": "local", "SC_WEB_DOMAIN": ""}
    process = subprocess.Popen([sys.executable, str(PROJECT / "run_web.py"), "--port", str(port), "--db", str(database)],
                               env=environment, cwd=PROJECT, stdout=log, stderr=log,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    try:
        from urllib.request import urlopen
        limit = time.monotonic() + 15
        while time.monotonic() < limit:
            if process.poll() is not None:
                break
            try:
                with urlopen(f"{origin}/api/health", timeout=.5) as response:
                    assert b'"web":true' in response.read()
                    return process
            except OSError:
                time.sleep(.05)
        log.seek(0)
        raise AssertionError(log.read().decode(errors="replace"))
    except BaseException:
        stop(process)
        raise


def stop(process):
    if process and process.poll() is None:
        process.terminate()
        process.wait(timeout=10)


def approve(db, address, administrator=False):
    connection = sqlite3.connect(db)
    connection.row_factory = sqlite3.Row
    try:
        if administrator:
            bootstrap_super_admin(WebAccounts(connection), address)
        else:
            Accounts(connection).approve_local(address)
    finally:
        connection.close()


def begin_registration(page, origin, first, last, address):
    page.goto(origin)
    page.get_by_role("heading", name=re.compile("Secure conversations")).wait_for()
    page.goto(f"{origin}/register")
    page.get_by_label("First name").fill(first)
    page.get_by_label("Last name").fill(last)
    page.get_by_label("Email address").fill(address)
    page.get_by_label("Department").select_option("Engineering")
    page.get_by_label("Job title").fill("Engineer")
    page.get_by_label("Password", exact=True).fill(PASSWORD)
    page.get_by_label("Confirm password").fill(PASSWORD)
    with page.expect_response(f"{origin}/api/register*", timeout=25000) as registration:
        page.get_by_role("button", name="Create account", exact=True).click()
    response = registration.value
    assert response.status == 201, (address, response.status, response.json().get("error"))
    body = response.request.post_data_json
    assert set(body) == {"email", "first", "last", "department", "title", "password", "invite", "avatar", "public_key", "signing_key"}
    assert all(not RSA.import_key(base64.b64decode(body[field])).has_private() for field in ("public_key", "signing_key"))
    page.get_by_role("heading", name="Check your email").wait_for()
    return response.json()


def register(page, origin, smtp, first, last, address, *, verify_by_code=False, release_delivery=None):
    enrollment = begin_registration(page, origin, first, last, address)
    if release_delivery:
        assert not enrollment["error"], enrollment["error"]
        page.get_by_text("Sending your verification email…", exact=True).wait_for()
        assert smtp.messages.empty()
        with page.expect_response(f"{origin}/api/resend") as delivery:
            release_delivery()
        assert delivery.value.status == 200 and delivery.value.json()["sent"] is True
    message = smtp.messages.get(timeout=8)
    assert message["To"] == address
    assert message["Subject"] == "Verify your SecureConnect Enterprise account"
    link = mail_link(message, "verify")
    assert link.startswith(f"{origin}/verify-email?")
    if verify_by_code:
        code = verification_code(message)
        page.get_by_label("Email verification code").fill(code)
        with page.expect_response(f"{origin}/api/verify-code") as confirmation:
            page.get_by_role("button", name="Verify email code").click()
        assert confirmation.value.status == 200, confirmation.value.json()
        page.get_by_role("heading", name="Email successfully verified!").wait_for()
        assert page.request.get(link).status == 410
        return
    verify = page.context.new_page()
    verify.goto(link)
    with verify.expect_response(lambda response: response.request.method == "POST") as confirmation:
        verify.get_by_role("button", name="Verify your email address").click()
    assert confirmation.value.status == 200, confirmation.value.text()[:400]
    verify.get_by_role("heading", name="Email successfully verified!").wait_for()
    assert verify.request.get(link).status == 410
    verify.close()


def verification_code(message):
    plain = next(part.get_payload(decode=True).decode() for part in message.walk() if part.get_content_type() == "text/plain")
    return re.search(r"Your verification code: (\d{6})", plain)[1]


class PausableMailbox(Mailbox):
    def handle(self):
        if self.server.deliver.wait(timeout=35):
            super().handle()


def sign_in(page, origin, address, password=PASSWORD, *, admin_mailbox=None):
    page.goto(f"{origin}/login")
    page.get_by_label("Email address").fill(address)
    page.get_by_label("Password", exact=True).fill(password)
    with page.expect_response(f"{origin}/api/login") as login:
        page.get_by_role("button", name="Sign in", exact=True).click()
    response = login.value
    result = response.json()
    assert response.status == 200 and result.get("state") == "active", (address, response.status, result.get("error", result.get("state")))
    page.wait_for_url(re.compile(r"/chat$"), timeout=24000)
    if admin_mailbox:
        page.get_by_role("heading", name="Administrator verification").wait_for()
        mail = admin_mailbox.messages.get(timeout=15)
        assert mail["To"] == address and mail["Subject"] == "SecureConnect Enterprise administrator sign-in code"
        code = re.search(r"Your administrator sign-in code: (\d{6})", mail.get_payload(decode=True).decode())[1]
        page.get_by_label("Email sign-in code").fill(code)
        page.get_by_role("button", name="Verify code").click()
        page.get_by_role("link", name="Admin", exact=True).wait_for()


def open_chat(page, name):
    page.locator(".conversation-row").filter(has_text=name).click()
    page.get_by_role("heading", name=name, exact=True).wait_for()


def say(page, message):
    page.get_by_role("textbox", name="Type a message").fill(message)
    page.get_by_role("button", name="Send", exact=True).click()


def received(page, message):
    page.get_by_role("log", name="Message history").get_by_text(message, exact=True).wait_for()


def receive_file(sender, recipient, name, raw, mime=None):
    if sender:
        sender.locator('.composer input[type=file]').set_input_files({"name": name, "mimeType": mime, "buffer": raw})
        sender.get_by_role("button", name="Send", exact=True).click()
    card = recipient.locator(".file-card").filter(has_text=name)
    with recipient.expect_download(timeout=12000) as transfer:
        card.get_by_role("button", name="Download", exact=True).click()
    assert Path(transfer.value.path()).read_bytes() == raw


def watch_relay(page):
    urls, frames = [], []

    def observe(socket):
        urls.append(socket.url)
        socket.on("framesent", lambda data: frames.append(json.loads(data)))

    page.on("websocket", observe)
    return urls, frames


def check_private_envelopes(db, frames, sender, recipient, page, messages, files):
    identities = {email: (name, key) for email, name, key in db.execute("SELECT email,name,public_key FROM accounts JOIN users USING(name)")}
    name, sender_key = identities[sender]
    peer, peer_key = identities[recipient]
    envelopes = [frame["envelope"] for frame in frames if frame["type"] == "send" and frame["envelope"]["recipient"] == peer]
    for envelope in envelopes:
        assert envelope["sender"] == name
        assert envelope["sender_key"] == sha256(sender_key).hexdigest()
        assert envelope["recipient_key"] == sha256(peer_key).hexdigest()
        payload = db.execute("SELECT envelope FROM messages WHERE id=?", (envelope["id"],)).fetchone()[0]
        assert payload == wire.canonical(envelope)
        assert all(text.encode() not in payload for text in messages | files.keys())
    # Independently unwrap each captured envelope with the recipient's own Web Crypto key.
    opened = page.evaluate(r'''async ({ recipient, envelopes, headers, label }) => {
        const identity = await new Promise((resolve, reject) => {
            const open = indexedDB.open('secureconnect.enterprise.web');
            open.onerror = () => reject(open.error);
            open.onsuccess = () => {
                const db = open.result;
                const request = db.transaction('data').objectStore('data').get(`identity:${recipient}`);
                request.onsuccess = () => { db.close(); resolve(request.result); };
                request.onerror = () => { db.close(); reject(request.error); };
            };
        });
        if (identity.decrypt.extractable || identity.sign.extractable) throw Error('Extractable browser private key');
        const bytes = value => Uint8Array.from(atob(value), char => char.charCodeAt(0));
        return Promise.all(envelopes.map(async (envelope, i) => {
            const material = new Uint8Array(await crypto.subtle.decrypt({name: 'RSA-OAEP', label: bytes(label)},
                identity.decrypt, bytes(envelope.to_recipient)));
            const key = await crypto.subtle.importKey('raw', material, 'AES-GCM', false, ['decrypt']);
            const ciphertext = new Uint8Array([...bytes(envelope.ciphertext), ...bytes(envelope.tag)]);
            const clear = await crypto.subtle.decrypt({name: 'AES-GCM', iv: bytes(envelope.nonce),
                additionalData: bytes(headers[i])}, key, ciphertext);
            return { material: Array.from(material), content: JSON.parse(new TextDecoder().decode(clear)) };
        }));
    }''', {"recipient": recipient, "envelopes": envelopes, "headers": [wire.encode(crypto._header(value)) for value in envelopes],
           "label": wire.encode(crypto.WRAP_LABEL)})
    keys = {bytes(item["material"]) for item in opened}
    assert len(keys) == len(envelopes) and all(len(key) == 32 for key in keys)
    assert {item["content"]["text"] for item in opened if item["content"]["kind"] == "text"} == messages
    descriptors = [item["content"] for item in opened if item["content"]["kind"] == "file"]
    assert {value["name"] for value in descriptors} == files.keys()
    for value in descriptors:
        key = base64.b64decode(value["key"])
        assert len(key) == 32 and key not in keys
        keys.add(key)
        data = files[value["name"]]
        rows = db.execute("SELECT idx,payload FROM attachment_chunks WHERE id=? ORDER BY idx", (value["transfer"],)).fetchall()
        assert [index for index, _ in rows] == list(range((len(data) + CHUNK - 1) // CHUNK))
        uploaded = {frame["index"]: base64.b64decode(frame["payload"]) for frame in frames
                    if frame["type"] == "file_put" and frame["id"] == value["transfer"]}
        assert uploaded == dict(rows)
        assert all(payload != data[index * CHUNK:(index + 1) * CHUNK] for index, payload in rows)
        assert b"".join(open_chunk(key, value["transfer"], len(data), index, payload) for index, payload in rows) == data
    return keys


def edit_members(page):
    control = page.get_by_role("button", name="Edit group membership")
    if not control.is_visible():
        page.get_by_label("Conversation options").click()
    control.click()


def test_pending_web_account_resend_and_change_address(tmp_path, certificates):
    chrome = settings()
    port = free_port()
    origin = f"http://localhost:{port}"
    database = tmp_path / "mail.sqlite3"
    smtp = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Mailbox)
    smtp.tls = server_tls(certificates / "server.pem", certificates / "server-key.pem")
    smtp.messages = Queue()
    smtp.credentials = ("synthetic-smtp-user", "synthetic-authentication-secret")
    threading.Thread(target=smtp.serve_forever, daemon=True).start()
    log = (tmp_path / "server.log").open("w+b")
    process = None
    first = "temporary@example.test"
    updated = "corrected@example.test"
    try:
        process = start_relay(origin, port, database, certificates, smtp, log, delivery=False)
        with sync_playwright() as driver:
            browser = driver.chromium.launch(executable_path=str(chrome), chromium_sandbox=True)
            page = browser.new_context().new_page()
            begin_registration(page, origin, "Mailbox", "Test", first)
            page.get_by_role("alert").get_by_text(re.compile("SMTP has not been configured")).wait_for()
            assert smtp.messages.empty()
            stop(process)
            process = start_relay(origin, port, database, certificates, smtp, log)

            page.goto(f"{origin}/login")
            page.get_by_label("Email address").fill(first)
            page.get_by_label("Password", exact=True).fill(PASSWORD)
            page.get_by_role("button", name="Sign in", exact=True).click()
            page.get_by_role("heading", name="Check your email").wait_for()
            page.get_by_role("button", name="Resend verification email").click()
            mail = smtp.messages.get(timeout=20)
            assert mail["To"] == first and mail["Subject"] == "Verify your SecureConnect Enterprise account"
            first_link = mail_link(mail, "verify")
            assert first_link.startswith(f"{origin}/verify-email?")

            page.get_by_role("button", name="Change email address").click()
            page.get_by_label("New email address").fill(updated)
            page.get_by_role("button", name="Send verification email").click()
            mail = smtp.messages.get(timeout=20)
            assert mail["To"] == updated
            assert page.request.get(first_link).status == 410
            link = mail_link(mail, "verify")
            code = verification_code(mail)
            field = page.get_by_label("Email verification code")
            field.fill(f"{(int(code) + 1) % 1_000_000:06d}")
            page.get_by_role("button", name="Verify email code").click()
            page.get_by_role("alert").get_by_text("This verification code is incorrect.").wait_for()
            field.fill(code)
            with page.expect_response(lambda response: response.url.endswith("/api/verify-code")) as response:
                page.get_by_role("button", name="Verify email code").click()
            assert response.value.status == 200, response.value.text()[:400]
            page.get_by_role("heading", name="Email successfully verified!").wait_for()
            assert page.request.post(response.value.url, data=response.value.request.post_data_json).status == 409
            assert page.request.get(link).status == 410
            approve(database, updated)
            sign_in(page, origin, updated)
            browser.close()
    finally:
        stop(process)
        log.close()
        smtp.shutdown()
        smtp.server_close()


def test_three_independent_browsers_over_the_real_web_stack(tmp_path, certificates):
    chrome = settings()
    port = free_port()
    origin = f"http://localhost:{port}"
    database = tmp_path / "web.sqlite3"
    smtp = socketserver.ThreadingTCPServer(("127.0.0.1", 0), PausableMailbox)
    smtp.tls = server_tls(certificates / "server.pem", certificates / "server-key.pem")
    smtp.messages = Queue()
    smtp.credentials = ("synthetic-smtp-user", "synthetic-authentication-secret")
    smtp.deliver = threading.Event()
    threading.Thread(target=smtp.serve_forever, daemon=True).start()
    screenshots = os.environ.get("SECURECONNECT_WEB_SCREENSHOTS")
    log = (tmp_path / "server.log").open("w+b")
    process = None
    try:
        process = start_relay(origin, port, database, certificates, smtp, log)
        with sync_playwright() as driver:
            browser = driver.chromium.launch(executable_path=str(chrome), chromium_sandbox=True,
                                             args=["--use-fake-device-for-media-stream", "--use-fake-ui-for-media-stream"])
            users = [("Alice", "Martin", "alice@example.test"), ("Bob", "Chen", "bob@example.test"), ("Carol", "Diaz", "carol@example.test")]
            pages = [browser.new_context(viewport={"width": 1380, "height": 870}).new_page() for _ in users]
            alice, bob, carol = pages
            alice_urls, alice_frames = watch_relay(alice)
            bob_urls, bob_frames = watch_relay(bob)
            assert alice.request.get(f"{origin}/api/admin").status == 401
            assert alice.request.post(f"{origin}/api/login", headers={"Origin": "https://untrusted.example"}, data={}).status == 403
            if screenshots:
                alice.goto(origin)
                alice.screenshot(path=str(Path(screenshots) / "web-welcome.png"), animations="disabled")
                alice.goto(f"{origin}/login")
                alice.screenshot(path=str(Path(screenshots) / "web-login.png"), animations="disabled")
            for index, (first, last, address) in enumerate(users):
                page = pages[index]
                register(page, origin, smtp, first, last, address, verify_by_code=index != 0,
                         release_delivery=smtp.deliver.set if index == 0 else None)
                page.get_by_role("heading", name="Email successfully verified!").wait_for()
                assert "still needs to approve" in page.locator("main").inner_text()
                approve(database, address, index == 0)
                sign_in(page, origin, address, admin_mailbox=smtp if index == 0 else None)

            alice.get_by_role("link", name="Admin", exact=True).click()
            alice.get_by_role("heading", name="Overview", exact=True).wait_for()
            alice.get_by_text("Total employees", exact=True).wait_for()
            if screenshots:
                alice.screenshot(path=str(Path(screenshots) / "web-admin.png"), animations="disabled")
            alice.get_by_role("button", name="Employees", exact=True).click()
            alice.get_by_role("button", name="Bob Chen", exact=True).click()
            alice.get_by_role("dialog", name="Bob Chen").get_by_label("Assign department").wait_for()
            alice.get_by_role("button", name="Close", exact=True).click()
            alice.get_by_role("link", name="Messenger", exact=True).click()
            assert bob.get_by_role("link", name="Admin", exact=True).count() == 0

            for page, contact in ((alice, "Bob Chen"), (bob, "Alice Martin")):
                open_chat(page, contact)
                expect(page.get_by_role("button", name="Verify identity")).to_have_count(0)
                expect(page.get_by_role("textbox", name="Type a message")).to_be_enabled()
                expect(page.get_by_role("button", name="Attachment")).to_be_enabled()
                expect(page.get_by_role("button", name="Record voice message")).to_be_enabled()

            alice.get_by_role("link", name="Admin", exact=True).click()
            alice.get_by_role("button", name="Groups & Channels", exact=True).click()
            alice.get_by_role("link", name="Company Announcements", exact=True).click()
            announcement = alice.get_by_role("dialog")
            announcement.get_by_role("button", name="Select all active colleagues").click()
            announcement.get_by_role("button", name="Save membership").click()
            alice.get_by_role("heading", name="Company Announcements", exact=True).wait_for()
            say(alice, "Fixture company announcement for all active colleagues.")
            for colleague in (bob, carol):
                open_chat(colleague, "Company Announcements")
                received(colleague, "Fixture company announcement for all active colleagues.")
                assert colleague.get_by_role("textbox", name="Type a message").is_disabled()

            open_chat(alice, "Bob Chen")
            open_chat(bob, "Alice Martin")
            text = "Synthetic private message — café 🔒"
            say(alice, text)
            received(bob, text)
            reply = "The reply arrived in real time."
            say(bob, reply)
            received(alice, reply)
            if screenshots:
                alice.screenshot(path=str(Path(screenshots) / "web-chat.png"), animations="disabled")
                bob.set_viewport_size({"width": 393, "height": 852})
                bob.screenshot(path=str(Path(screenshots) / "web-mobile-chat.png"), animations="disabled")
                assert bob.evaluate("document.documentElement.scrollWidth === window.innerWidth")
                bob.set_viewport_size({"width": 1380, "height": 870})
            outgoing = {"diagram.png": ("image/png", PNG), "brief.pdf": ("application/pdf", PDF),
                        "clip.mp4": ("video/mp4", VIDEO_FIXTURE)}
            for name, (mime, raw) in outgoing.items():
                receive_file(alice, bob, name, raw, mime)
            alice.get_by_role("button", name="Record voice message").click()
            alice.get_by_text("Recording voice message…", exact=True).wait_for()
            alice.get_by_role("button", name="Cancel recording").click()
            assert alice.locator(".attachment-strip").count() == 0
            alice.get_by_role("button", name="Record voice message").click()
            recording = alice.get_by_role("button", name="Stop recording")
            recording.wait_for()
            alice.wait_for_timeout(450)
            recording.click()
            voice_name = "Voice message.weba"
            alice.locator(".attachment-strip").get_by_text(voice_name).wait_for()
            alice.get_by_role("button", name="Send", exact=True).click()
            voice_card = bob.locator(".file-card").filter(has_text=voice_name)
            voice_card.get_by_role("button", name="Preview", exact=True).click()
            assert voice_card.locator("audio").evaluate("audio => audio.play().then(() => { audio.pause(); return true; })")
            with bob.expect_download() as recording_download:
                voice_card.get_by_role("button", name="Download", exact=True).click()
            voice_data = Path(recording_download.value.path()).read_bytes()
            assert voice_data.startswith(b"\x1a\x45\xdf\xa3")  # WebM EBML header
            outgoing[voice_name] = ("audio/webm", voice_data)
            reply_file = b"Synthetic multi-chunk private attachment\n" * 3000
            receive_file(bob, alice, "reply.txt", reply_file, "text/plain")

            alice.get_by_role("button", name="New group", exact=True).click()
            editor = alice.get_by_role("dialog")
            editor.get_by_label("Name", exact=True).fill("Engineering review")
            editor.get_by_label("Bob Chen").check()
            editor.get_by_role("button", name="Save membership").click()
            alice.get_by_role("heading", name="Engineering review").wait_for()
            open_chat(bob, "Engineering review")
            say(alice, "Fixture group message before adding Carol.")
            received(bob, "Fixture group message before adding Carol.")
            edit_members(alice)
            alice.get_by_role("dialog").get_by_label("Carol Diaz").check()
            alice.get_by_role("button", name="Save membership").click()
            alice.get_by_text("3 members", exact=True).wait_for()
            open_chat(carol, "Engineering review")
            say(alice, "Fixture group message to all members.")
            received(carol, "Fixture group message to all members.")
            assert carol.get_by_text("Fixture group message before adding Carol.", exact=True).count() == 0
            edit_members(alice)
            alice.get_by_role("dialog").get_by_label("Carol Diaz").uncheck()
            alice.get_by_role("button", name="Save membership").click()
            alice.get_by_text("2 members", exact=True).wait_for()
            open_chat(bob, "Engineering review")
            say(alice, "Fixture message after removing Carol.")
            received(bob, "Fixture message after removing Carol.")
            assert carol.get_by_text("Fixture message after removing Carol.", exact=True).count() == 0
            carol.goto(f"{origin}/login")
            open_chat(alice, "Carol Diaz")
            alice.locator('.chat-identity').get_by_text(re.compile(r'Offline|Last seen')).wait_for()
            say(alice, "Fixture sent while Carol is offline.")
            received(alice, "Fixture sent while Carol is offline.")
            sign_in(carol, origin, users[2][2])
            open_chat(carol, "Alice Martin")
            received(carol, "Fixture sent while Carol is offline.")
            socket_url = origin.replace("http", "ws", 1) + "/ws"
            assert set(alice_urls) == set(bob_urls) == {socket_url}
            with closing(sqlite3.connect(database)) as db:
                alice_keys = check_private_envelopes(db, alice_frames, users[0][2], users[1][2], bob, {text},
                                                    {name: raw for name, (_, raw) in outgoing.items()})
                bob_keys = check_private_envelopes(db, bob_frames, users[1][2], users[0][2], alice, {reply}, {"reply.txt": reply_file})
                assert alice_keys.isdisjoint(bob_keys)

            alice.get_by_role("link", name="Admin", exact=True).click()
            alice.get_by_role("heading", name="Overview", exact=True).wait_for()
            alice.get_by_text("Recent service activity", exact=True).wait_for()
            alice.get_by_role("link", name="Lab", exact=True).click()
            alice.get_by_label("Scenario").select_option("tampered")
            alice.get_by_role("button", name="Run scenario").click()
            alice.get_by_text("Attack detected", exact=True).wait_for()
            if screenshots:
                alice.screenshot(path=str(Path(screenshots) / "web-security-lab.png"))

            benchmark_status = {"state": "idle"}
            benchmark_route = f"{origin}/api/lab/benchmark"

            def benchmark_progress(route):
                starting = route.request.method == "POST"
                if starting:
                    parameters = route.request.post_data_json
                    assert parameters.pop("background") is True
                    benchmark_status.update(state="running", **parameters)
                route.fulfill(status=202 if starting else 200, json=benchmark_status)

            alice.route(benchmark_route, benchmark_progress)
            alice.get_by_role("button", name="Analytics").click()
            alice.get_by_role("button", name="Run benchmark").click()
            alice.get_by_role("status").filter(has_text="The benchmark is running on the server").wait_for()
            expect(alice.get_by_role("button", name="Running experiment…")).to_be_disabled()
            alice.get_by_role("button", name="Scenarios").click()
            alice.get_by_role("button", name="Analytics").click()
            alice.get_by_role("status").filter(has_text="The benchmark is running on the server").wait_for()
            benchmark_status.update(state="complete", results=[{"algorithm": "AES-256-GCM", "operation": "Encrypt",
                                    "bytes": 1024, "protected_bytes": 1052, "mean_ms": 1.0, "median_ms": 1.0,
                                    "stdev_ms": 0.1, "mib_s": 0.97}])
            alice.get_by_role("heading", name="Measured performance").wait_for()
            expect(alice.get_by_role("button", name="Run benchmark")).to_be_enabled()
            alice.unroute(benchmark_route)

            bob.goto(f"{origin}/forgot-password")
            bob.get_by_label("Email address").fill(users[1][2])
            bob.get_by_role("button", name="Send reset link").click()
            reset = mail_link(smtp.messages.get(timeout=8), "reset")
            bob.goto(reset)
            new_password = "quiet cedar orchard passphrase 36"
            bob.get_by_label("New password", exact=True).fill(new_password)
            bob.get_by_label("Confirm new password", exact=True).fill(new_password)
            with bob.expect_response(lambda response: response.request.method == "POST") as confirmation:
                bob.get_by_role("button", name="Set a new password").click()
            assert confirmation.value.status == 200, confirmation.value.text()[:400]
            bob.get_by_role("heading", name="Password updated").wait_for()
            sign_in(bob, origin, users[1][2], new_password)
            open_chat(bob, "Alice Martin")
            received(bob, text)

            stop(process)
            process = start_relay(origin, port, database, certificates, smtp, log)
            bob.get_by_text("Connected", exact=True).wait_for(timeout=20000)
            bob.goto(f"{origin}/login")
            bob.evaluate('''() => new Promise((resolve, reject) => {
                const open = indexedDB.open('secureconnect.enterprise.web');
                open.onerror = () => reject(open.error);
                open.onsuccess = () => {
                    const db = open.result;
                    const tx = db.transaction('data', 'readwrite');
                    const cursor = tx.objectStore('data').openKeyCursor();
                    cursor.onsuccess = () => {
                        const row = cursor.result;
                        if (!row) return;
                        if (String(row.key).endsWith(':ciphertext')) tx.objectStore('data').delete(row.key);
                        row.continue();
                    };
                    tx.oncomplete = () => { db.close(); resolve(); };
                    tx.onabort = () => { db.close(); reject(tx.error); };
                };
            })''')
            sign_in(bob, origin, users[1][2], new_password)
            open_chat(bob, "Alice Martin")
            received(bob, text)
            received(bob, reply)
            alice.get_by_role("link", name="Chats", exact=True).click()
            alice.get_by_text("Connected", exact=True).wait_for(timeout=20000)
            open_chat(alice, "Bob Chen")
            receive_file(None, alice, "reply.txt", reply_file)
            for name, (_, raw) in outgoing.items():
                receive_file(None, bob, name, raw)

            # Simulate a changed directory key in this isolated relay. Bob must keep the saved pair.
            with closing(sqlite3.connect(database)) as db, db:
                alternative_key = db.execute("SELECT public_key FROM users JOIN accounts USING(name) WHERE email=?",
                                             (users[2][2],)).fetchone()[0]
                db.execute("UPDATE browser_identities SET signing=? WHERE name=(SELECT name FROM accounts WHERE email=?)",
                           (alternative_key, users[0][2]))
            sign_in(bob, origin, users[1][2], new_password)
            open_chat(bob, "Alice Martin")
            bob.get_by_text("This contact’s security key changed. Sending is paused.").wait_for()
            expect(bob.get_by_role("textbox", name="Type a message")).to_be_disabled()
            expect(bob.get_by_role("button", name="Attachment")).to_be_disabled()
            expect(bob.get_by_role("button", name="Record voice message")).to_be_disabled()
            received(bob, text)
            browser.close()
    finally:
        stop(process)
        log.close()
        smtp.deliver.set()
        smtp.shutdown()
        smtp.server_close()
