"""Version 1 wire formats and validation shared by clients and the relay."""

import base64
import binascii
import json
import re
from datetime import UTC, datetime
from uuid import UUID

VERSION = 1
MAX_TEXT = 4096  # UTF-8 bytes
FRAME_LIMIT = 160 * 1024
PAGE_SIZE = 12
DIRECTORY_PAGE = 64
MAX_CURSOR = 2**63 - 1
RSA_BYTES = 384
HEADER = ("v", "id", "sender", "recipient", "sender_key", "recipient_key", "created")
ROOM_HEADER = ("room", "epoch", "event")
BODY = ("nonce", "ciphertext", "tag", "to_recipient", "to_sender")


class ProtocolError(ValueError):
    pass


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def parse(raw):
    if not isinstance(raw, str):
        raise ProtocolError("Expected a JSON text frame.")

    def unique_object(fields):
        result = dict(fields)
        if len(result) != len(fields):
            raise ProtocolError("Duplicate JSON field.")
        return result

    try:
        value = json.loads(raw, object_pairs_hook=unique_object)
    except (ValueError, RecursionError) as exc:
        raise ProtocolError("Invalid JSON frame.") from exc
    if not isinstance(value, dict):
        raise ProtocolError("Expected a JSON object.")
    return value


def fields(value, names):
    if not isinstance(value, dict) or set(value) != set(names):
        raise ProtocolError("Unexpected fields.")


def encode(raw):
    return base64.b64encode(raw).decode("ascii")


def decode(value, minimum, maximum=None):
    maximum = minimum if maximum is None else maximum
    if not isinstance(value, str) or len(value) > 4 * ((maximum + 2) // 3):
        raise ProtocolError("Invalid binary field size.")
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ProtocolError("Invalid binary field.") from exc
    if not minimum <= len(raw) <= maximum or encode(raw) != value:
        raise ProtocolError("Invalid binary field encoding or size.")
    return raw


def username(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-z0-9_]{3,24}", value):
        raise ProtocolError("Use 3–24 lowercase letters, digits or underscores for the username.")
    return value


def password(value):
    if isinstance(value, str) and 12 <= len(value) <= 128:
        try:
            return value.encode("utf-8")
        except UnicodeError:
            pass
    raise ProtocolError("Use a passphrase of 12–128 characters.")


def fingerprint(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ProtocolError("Enter the complete 64-digit SHA-256 fingerprint.")
    return value


def cursor(value):
    if type(value) is not int or not 0 <= value <= MAX_CURSOR:
        raise ProtocolError("Invalid history cursor.")
    return value


def message_id(value):
    if not isinstance(value, str) or len(value) != 32:
        raise ProtocolError("Invalid message ID.")
    try:
        uid = UUID(hex=value)
    except ValueError as exc:
        raise ProtocolError("Invalid message ID.") from exc
    if uid.version != 4 or uid.hex != value:
        raise ProtocolError("Invalid message ID.")
    return value


def timestamp():
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def envelope(value):
    version = value.get("v") if isinstance(value, dict) else None
    if type(version) is not int or version not in (VERSION, 2):
        raise ProtocolError("Unsupported encryption version.")
    fields(value, (*header_fields(value), *BODY, "signature"))
    if version == 2:
        message_id(value["room"])
        message_id(value["event"])
        if not cursor(value["epoch"]):
            raise ProtocolError("Invalid group membership version.")
    message_id(value["id"])
    if username(value["sender"]) == username(value["recipient"]):
        raise ProtocolError("Choose a different user.")
    fingerprint(value["sender_key"])
    fingerprint(value["recipient_key"])
    created = value["created"]
    if not isinstance(created, str) or len(created) != 29:
        raise ProtocolError("Invalid message timestamp.")
    try:
        parsed = datetime.fromisoformat(created)
    except ValueError as exc:
        raise ProtocolError("Invalid message timestamp.") from exc
    if parsed.tzinfo != UTC or parsed.isoformat(timespec="milliseconds") != created:
        raise ProtocolError("Invalid message timestamp.")
    decode(value["nonce"], 12)
    decode(value["ciphertext"], 1, MAX_TEXT)
    decode(value["tag"], 16)
    for name in ("to_recipient", "to_sender", "signature"):
        decode(value[name], RSA_BYTES)
    return value


def header_fields(value):
    return (*HEADER, *ROOM_HEADER) if value["v"] == 2 else HEADER
