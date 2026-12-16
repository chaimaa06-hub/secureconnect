"""Authorization and metadata-only administration for the web workspace."""

import time

from starlette.responses import JSONResponse

from . import protocol as wire
from .accounts import AccountError, account_state, clean

MEMBER_ACTIONS = {"approve", "reject", "disable", "enable", "assign", "revoke_sessions", "delete", "set_role"}
SESSION_ACTIONS = {"reject", "disable", "revoke_sessions", "delete", "set_role"}
AUDIT_EVENTS = MEMBER_ACTIONS | {"bootstrap_super_admin", "membership_approved_by_operator", "company", "invitation_created",
                                 "department_add", "department_rename", "department_remove", "security_policy", "room_archive"}


class WebAdministration:
    async def admin(self, request):
        actor = self.auth(request, admin=True)
        accounts, db = self.accounts, self.accounts.db
        rows = db.execute("""SELECT accounts.*, d.status AS disposition, s.last_sign_in FROM accounts
            LEFT JOIN account_dispositions d USING(name) LEFT JOIN (
                SELECT actor,max(created) AS last_sign_in FROM security_events WHERE event='browser_connected' GROUP BY actor
            ) s ON s.actor=accounts.name WHERE coalesce(d.status,'')!='deleted'
            ORDER BY email""").fetchall()
        users = [{**accounts.profile(row), "last_sign_in": row["last_sign_in"]} for row in rows]
        all_events = db.execute("SELECT * FROM security_events ORDER BY id DESC LIMIT 500").fetchall()
        events = [{**dict(row), "audit": row["event"] in AUDIT_EVENTS,
                   "severity": "warning" if row["event"] in {"authentication_failed", "admin_mfa_failed", "access_denied",
                                                              "client_integrity_alert", "disable", "delete"} else "info"}
                  for row in all_events]
        activity = [dict(row) for row in db.execute("""SELECT created/86400 AS day,count(*) AS events,
            sum(event='account_registered') AS registrations,
            sum(event='browser_connected') AS connections FROM security_events GROUP BY day ORDER BY day DESC LIMIT 30""")]
        stats = {"employees": len(users), "active": sum(user["state"] == "active" for user in users),
                 "online": sum(self.online(user["name"]) for user in users),
                 "pending": sum(user["state"] in ("pending", "unverified") for user in users),
                 "disabled": sum(user["state"] == "disabled" for user in users),
                 "departments": len(accounts.departments())}
        for name, sql in {
            "groups and channels": "SELECT count(*) FROM rooms",
            "messages": "SELECT count(*) FROM messages WHERE json_extract(CAST(envelope AS TEXT),'$.v')=1 UNION ALL SELECT count(*) FROM room_events",
            "files": "SELECT count(*) FROM attachments WHERE complete=1",
            "authentication failures": "SELECT count(*) FROM security_events WHERE event='authentication_failed'",
            "security events": "SELECT count(*) FROM security_events",
        }.items():
            stats[name] = sum(row[0] for row in db.execute(sql))
        rooms = []
        for row in db.execute("""SELECT r.id,r.owner,r.created,r.manifest, a.id IS NOT NULL AS archived,
                (SELECT count(*) FROM room_members WHERE room=r.id AND departed=0) AS members
                FROM rooms r LEFT JOIN archived_rooms a ON a.id=r.id ORDER BY r.created DESC"""):
            manifest = wire.parse(row["manifest"].decode("ascii"))
            rooms.append({**{field: row[field] for field in ("id", "owner", "created", "archived", "members")},
                          **{field: manifest[field] for field in ("title", "kind", "department", "announcement")}})
        company = db.execute("SELECT name FROM companies WHERE id=1").fetchone()[0]
        invitations = [dict(row) for row in db.execute("SELECT email,expires,issuer FROM invitations WHERE expires>? ORDER BY expires DESC", (int(time.time()),))]
        return JSONResponse({"users": users, "events": events, "activity": activity, "stats": stats, "rooms": rooms,
                             "departments": accounts.departments(), "invitations": invitations, "company": company,
                             "invite_only": accounts.invite_only(), "role": accounts.role(actor)})

    async def admin_summary(self, request):
        self.auth(request, admin=True)
        count = self.accounts.db.execute("""SELECT count(*) FROM accounts WHERE verified=1 AND approved=0 AND disabled=0""").fetchone()[0]
        return JSONResponse({"pending": count})

    async def change_member(self, actor, action, data):
        name = wire.username(data.get("name"))
        db = self.accounts.db
        with db:
            db.execute("BEGIN IMMEDIATE")
            target = self.accounts.by_name(name)
            if not target or target["disposition"] == "deleted":
                raise AccountError("The employee was not found.", 404)
            actor_role = self.accounts.role(actor)
            target_role = self.accounts.role(target)
            if action != "assign" and name == actor["name"]:
                raise AccountError("You cannot perform this action on your own account.", 403)
            if target_role != "employee" and actor_role != "super_admin":
                raise AccountError("Only a Super Admin can manage administrator accounts.", 403)
            if action in ("delete", "disable", "set_role") and target_role == "super_admin":
                active = db.execute("""SELECT count(*) FROM super_admins JOIN accounts USING(name)
                              WHERE verified=1 AND approved=1 AND disabled=0 AND name!=?""", (name,)).fetchone()[0]
                if not active:
                    raise AccountError("At least one active Super Admin must remain.", 409)
            state = account_state(target)
            if action == "set_role":
                role = data.get("role")
                if actor_role != "super_admin" or role not in ("super_admin", "admin", "employee"):
                    raise AccountError("Only a Super Admin can assign roles.", 403)
                if state != "active" or role == target_role:
                    raise AccountError("Choose a different role for an active account.", 409)
                db.execute("UPDATE accounts SET role=? WHERE name=?", ("employee" if role == "employee" else "admin", name))
                db.execute("DELETE FROM super_admins WHERE name=?", (name,))
                if role == "super_admin":
                    db.execute("INSERT INTO super_admins VALUES (?)", (name,))
            elif action == "assign":
                department = clean(data.get("value"), "department", required=False)
                if department and department not in self.accounts.departments():
                    raise AccountError("Choose an existing department.")
                db.execute("UPDATE accounts SET department=? WHERE name=?", (department or None, name))
            elif action == "approve":
                if state != "pending":
                    raise AccountError("Only a verified account awaiting approval can be approved.", 409)
                db.execute("UPDATE accounts SET approved=1 WHERE name=?", (name,))
            elif action == "reject":
                if state not in ("pending", "unverified"):
                    raise AccountError("This application is no longer pending.", 409)
                db.execute("UPDATE accounts SET disabled=1 WHERE name=?", (name,))
                db.execute("INSERT INTO account_dispositions VALUES (?,'rejected')", (name,))
            elif action == "disable":
                db.execute("UPDATE accounts SET disabled=1 WHERE name=?", (name,))
            elif action == "enable":
                db.execute("DELETE FROM account_dispositions WHERE name=? AND status='rejected'", (name,))
                db.execute("UPDATE accounts SET disabled=0 WHERE name=?", (name,))
            elif action == "delete":
                if data.get("confirmation") != target["email"]:
                    raise AccountError("Enter the exact account email to confirm deletion.", 409)
                db.execute("DELETE FROM invitations WHERE email=?", (target["email"],))
                db.execute("DELETE FROM super_admins WHERE name=?", (name,))
                db.execute("DELETE FROM admin_totp WHERE name=?", (name,))
                db.execute("DELETE FROM admin_recovery WHERE name=?", (name,))
                db.execute("INSERT OR REPLACE INTO account_dispositions VALUES (?,'deleted')", (name,))
                db.execute("""UPDATE accounts SET email=?,first='',last='',title='',department=NULL,avatar='',status='',
                    last_seen=NULL,disabled=1,approved=0,verified=0,role='employee',password='' WHERE name=?""",
                    (name + "@deleted.invalid", name))
            if action in SESSION_ACTIONS:
                db.execute("DELETE FROM account_tokens WHERE name=?", (name,))
            self.accounts.log(action, actor["name"], name)
        if action in SESSION_ACTIONS:
            await self.revoke(name)
        self.changed()
        return JSONResponse({"ok": True})

    async def change_policy(self, actor, action, data):
        db = self.accounts.db
        if action == "security_policy":
            if self.accounts.role(actor) != "super_admin" or type(data.get("invite_only")) is not bool:
                raise AccountError("Only a Super Admin can set recruitment policy.", 403)
            with db:
                db.execute("INSERT OR REPLACE INTO admin_policies VALUES ('invite_only',?)", (data["invite_only"],))
                self.accounts.log(action, actor["name"])
        else:
            identifier = wire.message_id(data.get("room"))
            if type(data.get("archived")) is not bool or not db.execute("SELECT 1 FROM rooms WHERE id=?", (identifier,)).fetchone():
                raise AccountError("Choose a valid group or channel.")
            with db:
                if data["archived"]:
                    db.execute("INSERT OR IGNORE INTO archived_rooms VALUES (?)", (identifier,))
                else:
                    db.execute("DELETE FROM archived_rooms WHERE id=?", (identifier,))
                self.accounts.log(action, actor["name"], identifier)
            self.changed()
        return JSONResponse({"ok": True})
