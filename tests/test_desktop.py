import email
import json
import os
import re
import socket
import socketserver
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path
from queue import Queue
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen

from PySide6.QtCore import QSettings, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QLabel, QLineEdit

from secureconnect.accounts import Accounts
from secureconnect.desktop import EnterpriseWindow
from secureconnect.enterprise_config import Deployment
from secureconnect.tls import server_tls

PROJECT = Path(__file__).resolve().parent.parent
PASSWORD = "the quiet eucalyptus orchard 29"


class Mailbox(socketserver.StreamRequestHandler):
    def handle(self):
        connection = self.connection
        stream = connection.makefile("rb")
        secure = False
        credentials = getattr(self.server, "credentials", None)
        authenticated = credentials is None
        connection.sendall(b"220 SecureConnect test SMTP\r\n")
        try:
            while line := stream.readline():
                action = line.split(maxsplit=1)[0].upper()
                if action == b"EHLO":
                    response = (b"250-localhost\r\n250 AUTH PLAIN\r\n" if credentials else b"250 localhost\r\n") if secure else b"250-localhost\r\n250 STARTTLS\r\n"
                elif action == b"STARTTLS":
                    connection.sendall(b"220 Start TLS\r\n")
                    stream.close()
                    connection = self.server.tls.wrap_socket(connection, server_side=True)
                    stream = connection.makefile("rb")
                    secure = True
                    continue
                elif action == b"AUTH" and secure and credentials:
                    import base64

                    expected = f"\0{credentials[0]}\0{credentials[1]}".encode()
                    authenticated = line.split()[1:2] == [b"PLAIN"] and base64.b64decode(line.split()[-1]) == expected
                    response = b"235 Authentication accepted\r\n" if authenticated else b"535 Authentication rejected\r\n"
                elif action == b"DATA" and secure and authenticated:
                    connection.sendall(b"354 End with a dot\r\n")
                    data = []
                    while (line := stream.readline()) not in (b".\r\n", b""):
                        data.append(line)
                    self.server.messages.put(email.message_from_bytes(b"".join(data)))
                    response = b"250 Accepted\r\n"
                elif action == b"QUIT":
                    connection.sendall(b"221 Goodbye\r\n")
                    return
                elif action in (b"MAIL", b"RCPT", b"RSET", b"NOOP") and secure and authenticated:
                    response = b"250 OK\r\n"
                else:
                    response = b"530 TLS required\r\n"
                connection.sendall(response)
        finally:
            stream.close()
            if secure:
                connection.close()


def wait_until(check, what, seconds=45):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return
        QApplication.processEvents()
        time.sleep(.02)
    assert check(), what


def free_port():
    with socket.socket() as channel:
        channel.bind(("127.0.0.1", 0))
        return channel.getsockname()[1]


def mail_link(message, kind):
    assert message.is_multipart()
    parts = {part.get_content_type(): part.get_payload(decode=True).decode() for part in message.get_payload()}
    assert "30 minutes" in parts["text/html"]
    link_path = {"verify": r"verify(?:-email)?", "reset": r"reset(?:-password)?"}[kind]
    return re.search(rf"https?://[^\s]+/{link_path}\?token=[A-Za-z0-9_-]+", parts["text/plain"]).group()


def post(url, data, context, form=False):
    headers = {"Content-Type": "application/x-www-form-urlencoded" if form else "application/json"}
    body = (urlencode(data) if form else json.dumps(data)).encode()
    request = Request(url, data=body, headers=headers, method="POST")
    with urlopen(request, context=context, timeout=8) as response:
        return response.read()


def click(control):
    QTest.mouseClick(control, Qt.MouseButton.LeftButton)


def create(window, address, name):
    control = next(child for child in window.login_page.findChildren(type(window.sign_in_button)) if child.text() == "Create account")
    click(control)
    assert window.pages.currentWidget() is window.register_page
    window.reg_name.setText(name)
    window.reg_email.setText(address)
    window.reg_password.setText(PASSWORD)
    window.reg_confirm.setText(PASSWORD)
    click(window.register_button)
    wait_until(lambda: window.pages.currentWidget() is window.enroll_page or window.reg_error.isVisible(), "Registration stalled")
    assert window.pages.currentWidget() is window.enroll_page, window.reg_error.text()


def sign_in(window, address, password=PASSWORD):
    window.login_email.setText(address)
    window.login_password.setText(password)
    click(window.sign_in_button)
    wait_until(lambda: window.online or window.login_error.isVisible(), "Sign-in stalled")
    assert window.online, window.login_error.text()


def test_new_desktop_entry_and_enterprise_onboarding(tmp_path, certificates):
    ws_port, https_port = free_port(), free_port()
    while ws_port == https_port:
        https_port = free_port()
    origin = f"https://localhost:{https_port}"
    ca = certificates / "ca.pem"
    context = ssl.create_default_context(cafile=str(ca))
    database = tmp_path / "enterprise.sqlite3"
    smtp = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Mailbox)
    smtp.tls = server_tls(certificates / "server.pem", certificates / "server-key.pem")
    smtp.messages = Queue()
    threading.Thread(target=smtp.serve_forever, daemon=True).start()
    env = {**os.environ, "SMTP_HOST": "localhost", "SMTP_PORT": str(smtp.server_address[1]), "SMTP_USERNAME": "",
           "SMTP_PASSWORD": "", "SMTP_FROM_EMAIL": "secureconnect@example.test", "PUBLIC_BASE_URL": origin, "SSL_CERT_FILE": str(ca),
           "EMAIL_PROVIDER": "smtp", "RESEND_API_KEY": "", "SMTP_STARTTLS": "true"}
    log = (tmp_path / "relay.log").open("w+b")
    process = subprocess.Popen([sys.executable, str(PROJECT / "run_server.py"), "enterprise", "--host", "127.0.0.1",
                                "--port", str(ws_port), "--https-port", str(https_port), "--tls-dir", str(certificates),
                                "--db", str(database)], env=env, stdout=log, stderr=log,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    app = QApplication.instance() or QApplication(["SecureConnect Enterprise test"])
    app.setStyle("Fusion")
    profile = Deployment(origin, f"wss://localhost:{ws_port}/", str(ca))
    windows = []
    try:
        def listening():
            if process.poll() is not None:
                log.seek(0)
                raise AssertionError(log.read().decode(errors="replace"))
            try:
                with urlopen(origin + "/api/departments", context=context, timeout=.25) as response:
                    return bool(json.load(response)["departments"])
            except OSError:
                return False

        wait_until(listening, "The HTTPS API did not start")
        addresses = ("alice@example.test", "bob@gmail.test")
        for index, address in enumerate(addresses):
            data_dir = tmp_path / f"desktop-{index}"
            window = EnterpriseWindow(profile, data_dir, QSettings(str(data_dir / "settings.ini"), QSettings.Format.IniFormat))
            windows.append(window)
            window.show()
            wait_until(lambda: window.ready, "The desktop worker did not start")
            assert window.pages.currentWidget() is window.login_page
            assert window.theme == "Light"
            assert [edit.placeholderText() for edit in window.login_page.findChildren(QLineEdit)] == ["Email address", "Password"]
            labels = {label.text() for label in window.login_page.findChildren(QLabel)}
            assert "SecureConnect Enterprise" in labels and "Sign in to your relay" not in labels
            assert not labels.intersection({"Server URL", "CA certificate", "Username", "Account passphrase", "Local vault passphrase"})
            screenshots = os.environ.get("SECURECONNECT_TEST_SCREENSHOTS")
            if screenshots and index == 0:
                QApplication.processEvents()
                assert window.grab().save(str(Path(screenshots) / "enterprise-sign-in.png"))
            create(window, address, "Alice Martin" if index == 0 else "Bob Chen")
            if index == 0:
                assert json.loads(post(origin + "/api/login", {"email": address, "password": PASSWORD}, context))["state"] == "unverified"
                if screenshots:
                    QApplication.processEvents()
                    assert window.grab().save(str(Path(screenshots) / "enterprise-check-email.png"))
            received = smtp.messages.get(timeout=8)
            assert received["To"] == address
            assert received["Subject"] == "Verify your SecureConnect Enterprise account"
            link = mail_link(received, "verify")
            with urlopen(link, context=context, timeout=8) as result:
                assert b"Verify your email address" in result.read()
            assert window.enroll_title.text() == "Check your email"
            token = urlsplit(link).query.split("=", 1)[1]
            assert b"Email successfully verified" in post(origin + "/verify", {"token": token}, context, form=True)
            wait_until(lambda: window.enroll_title.text() == "Email successfully verified", "Desktop did not detect email verification")
            assert window.enrollment_state == "pending"
            if index == 0:
                assert json.loads(post(origin + "/api/login", {"email": address, "password": PASSWORD}, context))["state"] == "pending"
            db = sqlite3.connect(database)
            db.row_factory = sqlite3.Row
            try:
                row = db.execute("SELECT password FROM accounts WHERE email=?", (address,)).fetchone()
                assert row["password"].startswith("$argon2id$") and PASSWORD not in row["password"]
                assert db.execute("SELECT 1 FROM account_tokens WHERE digest=?", (token.encode(),)).fetchone() is None
                Accounts(db).approve_local(address, administrator=index == 0)
            finally:
                db.close()
            wait_until(lambda: window.enrollment_state == "active", "Desktop did not detect organizational approval")
            click(window.continue_button)
            sign_in(window, address)

        alice, bob = windows
        wait_until(lambda: len(alice.contacts) == 1 and len(bob.contacts) == 1, "Employee directory did not update")
        a, b = alice.profile["name"], bob.profile["name"]
        alice.open_peer(b)
        bob.open_peer(a)
        assert not alice.composer.isEnabled() and not bob.composer.isEnabled()
        alice.request("verify", b, bob.connection["fingerprint"])
        bob.request("verify", a, alice.connection["fingerprint"])
        wait_until(lambda: alice.composer.isEnabled() and bob.composer.isEnabled(), "Trusted contacts were not enabled")
        marker = "Enterprise test • visible only to Alice and Bob"
        alice.composer.setPlainText(marker)
        click(alice.send_button)
        wait_until(lambda: any(item.get("text") == marker for item in bob.view), "The recipient did not receive the message")
        reply = "The encrypted reply arrived."
        bob.composer.setPlainText(reply)
        click(bob.send_button)
        wait_until(lambda: any(item.get("text") == reply for item in alice.view), "The encrypted reply was not delivered")
        if screenshots:
            QApplication.processEvents()
            assert any(item.isVisible() and item.text() == reply for item in alice.message_panel.findChildren(QLabel))
            assert alice.grab().save(str(Path(screenshots) / "enterprise-conversation.png"))
        with sqlite3.connect(database) as inspected:
            envelope = inspected.execute("SELECT envelope FROM messages LIMIT 1").fetchone()[0]
            assert marker.encode() not in envelope
        try:
            post(origin + "/verify", {"token": token}, context, form=True)
        except HTTPError as exc:
            assert exc.code == 410
        else:
            raise AssertionError("An already-used verification token was accepted")

        document = tmp_path / "test-brief.txt"
        document.write_bytes(b"Confidential synthetic file chunk.\n" * 3000)
        alice.request("upload", "fixture-upload", b, str(document))
        wait_until(lambda: any(item.get("kind") == "file" for item in bob.view), "An encrypted attachment did not arrive")
        attachment = next(item for item in bob.view if item["kind"] == "file")
        exported = tmp_path / "downloaded-brief.txt"
        bob.request("download", "fixture-download", attachment, str(exported))
        wait_until(exported.is_file, "The encrypted attachment could not be downloaded")
        assert exported.read_bytes() == document.read_bytes()

        alice.request("room_save", {"id": None, "title": "Working group", "description": "Test workspace", "kind": "group",
                                    "department": "", "announcement": False, "members": [b]})
        wait_until(lambda: any(item.get("kind") == "group" for item in bob.contacts.values()), "The signed group was not discovered")
        identifier = next(name for name, item in bob.contacts.items() if item["kind"] == "group")
        bob.open_peer(identifier)
        alice.open_peer(identifier)
        wait_until(lambda: alice.composer.isEnabled() and bob.composer.isEnabled(), "Group keys could not be verified")
        alice.composer.setPlainText("Encrypted group message")
        click(alice.send_button)
        wait_until(lambda: any(item.get("text") == "Encrypted group message" for item in bob.view), "Group message was not delivered")

        reset_password = "another silver orchard passphrase 40"
        post(origin + "/api/forgot", {"email": addresses[1]}, context)
        mail = smtp.messages.get(timeout=8)
        reset_token = urlsplit(mail_link(mail, "reset")).query.split("=", 1)[1]
        assert b"Password updated" in post(origin + "/reset", {"token": reset_token, "password": reset_password,
                                                                "confirm": reset_password}, context, form=True)
        wait_until(lambda: bob.pages.currentWidget() is bob.login_page, "Password reset did not invalidate the active WSS session")
        sign_in(bob, addresses[1], reset_password)
        wait_until(lambda: a in bob.contacts, "The directory was not restored after sign-in")
        bob.open_peer(a)
        wait_until(lambda: any(item.get("text") == marker for item in bob.view), "Password reset did not preserve encrypted history")
    finally:
        for window in windows:
            window.close()
        try:
            wait_until(lambda: all(not w.worker.isRunning() for w in windows), "A Windows client worker did not exit")
        finally:
            process.terminate()
            process.wait(timeout=15)
            log.close()
            smtp.shutdown()
            smtp.server_close()
