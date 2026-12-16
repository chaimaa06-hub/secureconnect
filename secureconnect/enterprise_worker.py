"""Qt bridge for enterprise account requests and the messaging session."""

import asyncio
import logging

from PySide6.QtCore import QThread, Signal

from . import crypto, protocol as wire
from .accounts import AccountError, email
from .client import Denied, RemoteError
from .enterprise_client import API, EnterpriseSession, IdentityVault


class EnterpriseWorker(QThread):
    event = Signal(str, object)

    def __init__(self, deployment, data_dir, parent=None):
        super().__init__(parent)
        self.deployment, self.data_dir = deployment, data_dir
        self.loop = self.owner = self.session = self.chat_task = self.enrollment = None
        self.background = set()
        self.requests = {}

    def run(self):
        try:
            asyncio.run(self.work())
        except asyncio.CancelledError:
            pass
        except (OSError, ValueError) as exc:
            self.event.emit("problem", ("configuration", str(exc)))
        finally:
            self.loop = self.owner = None

    async def work(self):
        self.loop = asyncio.get_running_loop()
        self.owner = asyncio.current_task()
        if self.isInterruptionRequested():
            return
        self.api = API(self.deployment)
        self.vault = IdentityVault(self.data_dir, self.api.authority)
        self.event.emit("worker_ready", None)
        try:
            await asyncio.Future()
        finally:
            if self.chat_task:
                self.chat_task.cancel()
            for task in self.background:
                task.cancel()
            await asyncio.gather(*(set(self.background) | ({self.chat_task} if self.chat_task else set())), return_exceptions=True)
            await self.api.close()

    def submit(self, action, *args):
        loop = self.loop
        if loop and not loop.is_closed():
            try:
                loop.call_soon_threadsafe(self.spawn, action, args)
            except RuntimeError:
                pass

    def stop(self):
        self.requestInterruption()
        loop, task = self.loop, self.owner
        if loop and task:
            try:
                loop.call_soon_threadsafe(task.cancel)
            except RuntimeError:
                pass

    def spawn(self, action, args):
        if action in {"select", "older", "verify", "send", "room_save", "room_leave", "edit", "delete", "react", "read",
                      "pref", "upload", "download", "cancel_transfer"}:
            if self.session:
                self.session.submit(action, *args)
            return
        if action in self.requests:
            return
        task = asyncio.create_task(self.dispatch(action, args))
        self.requests[action] = task
        self.background.add(task)
        task.add_done_callback(self.background.discard)
        task.add_done_callback(lambda _: self.requests.pop(action, None))

    async def dispatch(self, action, args):
        try:
            if action == "departments":
                self.event.emit(action, await self.api.request(action))
            elif action == "register":
                await self.register(args[0])
            elif action == "login":
                await self.login(*args)
            elif action == "leave_enrollment":
                self.enrollment = None
            elif action in ("poll", "resend", "change_email"):
                await self.enroll(action, args)
            elif action == "forgot":
                self.event.emit(action, await self.api.request(action, {"email": args[0]}))
            elif action == "sign_out":
                await self.sign_out()
            elif action == "backup_import":
                await asyncio.to_thread(self.vault.restore, *args)
                self.event.emit("status", "Identity restored on this Windows profile.")
            elif action == "backup_export" and self.session:
                await asyncio.to_thread(self.vault.export, self.session.address, *args)
                self.event.emit("status", "Encrypted identity backup saved.")
            elif self.session and action in ("admin", "admin_action", "profile", "password", "devices", "revoke_device"):
                route = {"admin_action": "admin/action", "revoke_device": "devices/revoke"}.get(action, action)
                result = await self.api.request(route, args[0] if args else None, self.session.token)
                self.event.emit(action, result)
        except (Denied, AccountError, RemoteError, crypto.CryptoError, wire.ProtocolError, OSError, ValueError) as exc:
            self.event.emit("problem", (action, str(exc)))
        except Exception:
            logging.getLogger(__name__).exception("Unexpected enterprise desktop request failure")
            self.event.emit("problem", (action, "SecureConnect could not complete the request."))

    async def register(self, payload):
        address = email(payload["email"])
        self.event.emit("status", "Creating your secure identity…")
        key = await asyncio.to_thread(self.vault.load, address, True)
        submitted = {**payload, "public_key": wire.encode(crypto.public_bytes(key))}
        result = await self.api.request("register", submitted)
        self.enrollment = {"token": result["enrollment"], "email": address}
        public = {field: result[field] for field in ("email", "sent", "error", "retry_after")}
        self.event.emit("enrollment", public)

    async def login(self, address, password):
        if self.chat_task and not self.chat_task.done():
            return
        address = email(address)
        result = await self.api.request("login", {"email": address, "password": password})
        if result["state"] == "unverified":
            self.enrollment = {"token": result["enrollment"], "email": address}
            self.event.emit("enrollment", {"email": address, "sent": False,
                                           "error": "Confirm your email with the link sent to you, or request a new email.", "retry_after": 0})
            return
        if result["state"] != "active":
            message = "Your organization has not approved this account yet." if result["state"] == "pending" else "Your account is disabled. Contact your administrator."
            raise Denied(message)
        key = await asyncio.to_thread(self.vault.load, address)
        self.session = EnterpriseSession(self.deployment, self.api, self.vault, result["name"], address, result["ticket"],
                                         key, self.event.emit)
        self.chat_task = asyncio.create_task(self.chat(self.session))

    async def chat(self, session):
        try:
            await session.run()
        except asyncio.CancelledError:
            raise
        except (Denied, RemoteError, crypto.CryptoError, OSError, ValueError) as exc:
            if self.session is session:
                self.event.emit("signed_out", str(exc))
        except Exception:
            logging.getLogger(__name__).exception("Enterprise chat session ended unexpectedly")
            self.event.emit("signed_out", "The chat session ended unexpectedly.")
        finally:
            if self.session is session:
                self.session = None

    async def enroll(self, action, args):
        current = self.enrollment
        if not current:
            return
        payload = {"enrollment": current["token"]}
        if action == "poll":
            result = await self.api.request("enrollment", payload)
            if self.enrollment is current:
                self.event.emit("enrollment_state", result)
        elif action == "resend":
            result = await self.api.request("resend", payload)
            if self.enrollment is current:
                self.event.emit("enrollment", {**result, "email": current["email"], "error": ""})
        else:
            replacement = email(args[0])
            key = await asyncio.to_thread(self.vault.load, current["email"])
            await asyncio.to_thread(self.vault.load, replacement, False, key)
            result = await self.api.request("change-email", {**payload, "email": replacement})
            current["email"] = replacement
            if self.enrollment is current:
                self.event.emit("enrollment", result)

    async def sign_out(self):
        session, task = self.session, self.chat_task
        self.session = self.chat_task = None
        if task:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        if session and session.token:
            try:
                await self.api.request("logout", {}, session.token)
            except RemoteError as exc:
                self.event.emit("signed_out", f"Signed out locally. {exc}")
                return
        self.event.emit("signed_out", "")
