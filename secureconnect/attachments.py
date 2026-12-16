"""End-to-end encrypted attachment chunks and authorized opaque relay storage."""

from pathlib import PureWindowsPath
import time

from Crypto.Cipher import AES

from . import protocol as wire

CHUNK = 64 * 1024
MAX_FILE = 50 * 1024**2
QUOTA = 1024**3
EXTENSIONS = {".png", ".jpg", ".jpeg", ".mp4", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
              ".zip", ".mp3", ".wav", ".ogg", ".m4a", ".txt", ".csv", ".flac", ".weba", ".webm"}


def filename(value):
    if (not isinstance(value, str) or not 1 <= len(value) <= 180 or value.endswith((".", " "))
            or any(ord(char) < 32 or char in '/\\:<>|?*"' or 0xD800 <= ord(char) <= 0xDFFF for char in value)
            or PureWindowsPath(value).is_reserved() or PureWindowsPath(value).suffix.lower() not in EXTENSIONS):
        raise wire.ProtocolError("Choose a supported image, video, audio file, document or ZIP archive.")
    return value


def file_size(size):
    if type(size) is not int or not 1 <= size <= MAX_FILE:
        raise wire.ProtocolError("Files must be between 1 byte and 50 MiB.")
    return size


def count(size):
    return (file_size(size) + CHUNK - 1) // CHUNK


def chunk_length(size, index):
    if type(index) is not int or not 0 <= index < count(size):
        raise wire.ProtocolError("Invalid attachment chunk index.")
    return min(CHUNK, size - index * CHUNK)


def cipher(key, identifier, size, index):
    length = chunk_length(size, index)
    result = AES.new(key, AES.MODE_GCM, nonce=index.to_bytes(12, "big"))
    result.update(b"SecureConnect attachment v1\x00" + wire.canonical([identifier, size, index, length]))
    return result


def seal_chunk(key, identifier, size, index, plaintext):
    if len(plaintext) != chunk_length(size, index):
        raise wire.ProtocolError("The source file changed during upload.")
    encrypted, tag = cipher(key, identifier, size, index).encrypt_and_digest(plaintext)
    return encrypted + tag


def open_chunk(key, identifier, size, index, payload):
    if len(payload) != chunk_length(size, index) + 16:
        raise wire.ProtocolError("Invalid attachment chunk length.")
    try:
        return cipher(key, identifier, size, index).decrypt_and_verify(payload[:-16], payload[-16:])
    except ValueError as exc:
        raise wire.ProtocolError("The attachment failed its integrity check.") from exc


class Attachments:
    def __init__(self, db):
        self.db = db
        db.executescript("""
            CREATE TABLE IF NOT EXISTS attachments(id TEXT PRIMARY KEY, owner TEXT NOT NULL REFERENCES accounts(name),
                size INTEGER NOT NULL, created INTEGER NOT NULL, complete INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS attachment_readers(id TEXT NOT NULL REFERENCES attachments(id) ON DELETE CASCADE,
                reader TEXT NOT NULL REFERENCES accounts(name), PRIMARY KEY(id,reader));
            CREATE TABLE IF NOT EXISTS attachment_chunks(id TEXT NOT NULL REFERENCES attachments(id) ON DELETE CASCADE,
                idx INTEGER NOT NULL, payload BLOB NOT NULL, PRIMARY KEY(id,idx));
        """)

    def handle(self, action, request, owner, active):
        identifier = wire.message_id(request.get("id"))
        db = self.db
        if action == "file_begin":
            size = file_size(request.get("size"))
            recipients = request.get("recipients")
            if not isinstance(recipients, list) or not 1 <= len(recipients) <= 12:
                raise wire.ProtocolError("Choose at least one authorized recipient.")
            readers = {wire.username(name) for name in recipients}
            if owner in readers or any(not active(name) for name in readers):
                raise wire.ProtocolError("An attachment recipient is unavailable.")
            with db:
                now = int(time.time())
                db.execute("DELETE FROM attachments WHERE complete=0 AND created<?", (now - 86400,))
                used = db.execute("SELECT coalesce(sum(size),0) FROM attachments WHERE owner=?", (owner,)).fetchone()[0]
                if used + size > QUOTA:
                    raise wire.ProtocolError("Your attachment storage quota is full.")
                if not db.execute("INSERT OR IGNORE INTO attachments(id,owner,size,created) VALUES (?,?,?,?)",
                                  (identifier, owner, size, now)).rowcount:
                    raise wire.ProtocolError("This attachment ID is already in use.")
                db.executemany("INSERT INTO attachment_readers VALUES (?,?)", [(identifier, name) for name in readers])
            return {"ok": True}

        row = db.execute("SELECT * FROM attachments WHERE id=?", (identifier,)).fetchone()
        if not row:
            raise wire.ProtocolError("The attachment is unavailable.")
        if action == "file_get":
            index = request.get("index")
            chunk_length(row["size"], index)
            if not row["complete"] or (owner != row["owner"] and not db.execute(
                    "SELECT 1 FROM attachment_readers WHERE id=? AND reader=?", (identifier, owner)).fetchone()):
                raise wire.ProtocolError("The attachment is unavailable.")
            payload = db.execute("SELECT payload FROM attachment_chunks WHERE id=? AND idx=?", (identifier, index)).fetchone()[0]
            return {"payload": wire.encode(payload)}
        if owner != row["owner"] or row["complete"]:
            raise wire.ProtocolError("The attachment cannot be changed.")
        with db:
            if action == "file_put":
                index = request.get("index")
                payload = wire.decode(request.get("payload"), chunk_length(row["size"], index) + 16)
                inserted = db.execute("INSERT OR IGNORE INTO attachment_chunks VALUES (?,?,?)", (identifier, index, payload))
                if not inserted.rowcount and db.execute("SELECT payload FROM attachment_chunks WHERE id=? AND idx=?",
                                                        (identifier, index)).fetchone()[0] != payload:
                    raise wire.ProtocolError("The chunk was already uploaded with different bytes.")
            elif action == "file_finish":
                delivered = db.execute("SELECT count(*) FROM attachment_chunks WHERE id=?", (identifier,)).fetchone()[0]
                if delivered != count(row["size"]):
                    raise wire.ProtocolError("The attachment upload is incomplete.")
                db.execute("UPDATE attachments SET complete=1 WHERE id=?", (identifier,))
            elif action == "file_cancel":
                db.execute("DELETE FROM attachments WHERE id=?", (identifier,))
            else:
                raise wire.ProtocolError("Unknown attachment command.")
        return {"ok": True}
