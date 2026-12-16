"""Identity validation, signed envelopes and the password-encrypted local vault."""

import hashlib
import hmac
from uuid import uuid4

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import scrypt
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Signature import pss

from . import protocol as wire

BITS = 3072
SCRYPT_N = 2**17
VAULT_VERSION = b"SCV1"
AUTH_DOMAIN = b"SecureConnect v1 authentication\x00"
MESSAGE_DOMAIN = b"SecureConnect v1 message\x00"
HEADER_DOMAIN = b"SecureConnect v1 header\x00"
WRAP_LABEL = b"SecureConnect v1 content key"


class CryptoError(ValueError):
    pass


def new_identity():
    return RSA.generate(BITS)


def public_bytes(key):
    return key.public_key().export_key(format="DER")


def public_key(data):
    try:
        key = RSA.import_key(data)
        if key.has_private() or key.size_in_bits() != BITS or key.e != 65537:
            raise ValueError
        if not key.n & 1 or data != public_bytes(key):
            raise ValueError
    except (ValueError, TypeError, IndexError, OverflowError) as exc:
        raise CryptoError("Expected a canonical 3072-bit RSA public key.") from exc
    return key


def key_fingerprint(key):
    return hashlib.sha256(public_bytes(key)).hexdigest()


def _auth_digest(action, name, challenge, key):
    transcript = [action, name, wire.encode(challenge), key_fingerprint(key)]
    return SHA256.new(AUTH_DOMAIN + wire.canonical(transcript))


def sign_auth(action, name, challenge, key):
    return pss.new(key).sign(_auth_digest(action, name, challenge, key))


def verify_auth(action, name, challenge, key, proof):
    try:
        pss.new(key).verify(_auth_digest(action, name, challenge, key), proof)
    except (ValueError, TypeError) as exc:
        raise CryptoError("Identity proof failed.") from exc


def _header(value):
    return HEADER_DOMAIN + wire.canonical({name: value[name] for name in wire.header_fields(value)})


def _message_digest(value):
    unsigned = {name: value[name] for name in (*wire.header_fields(value), *wire.BODY)}
    return SHA256.new(MESSAGE_DOMAIN + wire.canonical(unsigned))


def _oaep(key):
    return PKCS1_OAEP.new(key, hashAlgo=SHA256, label=WRAP_LABEL)


def seal(text, sender, recipient, own_key, peer_key, *, room=None):
    try:
        plaintext = text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise wire.ProtocolError("Message contains invalid text.") from exc
    if not plaintext.strip() or len(plaintext) > wire.MAX_TEXT:
        raise wire.ProtocolError("Write a message of 1–4096 UTF-8 bytes.")
    value = {
        "v": wire.VERSION, "id": uuid4().hex, "sender": sender, "recipient": recipient,
        "sender_key": key_fingerprint(own_key), "recipient_key": key_fingerprint(peer_key),
        "created": wire.timestamp(),
    }
    if room:
        value.update(v=2, **room)
    content_key = get_random_bytes(32)
    nonce = get_random_bytes(12)
    cipher = AES.new(content_key, AES.MODE_GCM, nonce=nonce)
    cipher.update(_header(value))
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    value.update(
        nonce=wire.encode(nonce), ciphertext=wire.encode(ciphertext), tag=wire.encode(tag),
        to_recipient=wire.encode(_oaep(peer_key).encrypt(content_key)),
        to_sender=wire.encode(_oaep(own_key.public_key()).encrypt(content_key)),
    )
    value["signature"] = wire.encode(pss.new(own_key).sign(_message_digest(value)))
    return wire.envelope(value)


def verify_envelope(value, sender_key, recipient_key, *, signing_key=None):
    wire.envelope(value)
    if (not hmac.compare_digest(value["sender_key"], key_fingerprint(sender_key))
            or not hmac.compare_digest(value["recipient_key"], key_fingerprint(recipient_key))):
        raise CryptoError("Message identity fingerprints do not match the trusted keys.")
    try:
        pss.new(signing_key or sender_key).verify(_message_digest(value), wire.decode(value["signature"], wire.RSA_BYTES))
    except (ValueError, TypeError) as exc:
        raise CryptoError("Message signature verification failed.") from exc


def open_message(value, name, peer, own_key, peer_key):
    wire.envelope(value)
    if (value["sender"], value["recipient"]) == (name, peer):
        verify_envelope(value, own_key, peer_key)
        wrapped = value["to_sender"]
    elif (value["sender"], value["recipient"]) == (peer, name):
        verify_envelope(value, peer_key, own_key)
        wrapped = value["to_recipient"]
    else:
        raise CryptoError("Message belongs to another conversation.")
    try:
        content_key = _oaep(own_key).decrypt(wire.decode(wrapped, wire.RSA_BYTES))
        if len(content_key) != 32:
            raise ValueError
        cipher = AES.new(content_key, AES.MODE_GCM, nonce=wire.decode(value["nonce"], 12))
        cipher.update(_header(value))
        return cipher.decrypt_and_verify(
            wire.decode(value["ciphertext"], 1, wire.MAX_TEXT), wire.decode(value["tag"], 16)
        ).decode("utf-8")
    except (ValueError, TypeError) as exc:
        raise CryptoError("Message decryption or authentication failed.") from exc


def password_hash(secret, salt):
    return hashlib.scrypt(secret, salt=salt, n=SCRYPT_N, r=8, p=1, maxmem=160 * 1024**2)


def lock_identity(key, secret, binding):
    salt, nonce = get_random_bytes(16), get_random_bytes(12)
    derived = scrypt(secret, salt, 32, N=SCRYPT_N, r=8, p=1)
    cipher = AES.new(derived, AES.MODE_GCM, nonce=nonce)
    cipher.update(VAULT_VERSION + binding)
    encrypted, tag = cipher.encrypt_and_digest(key.export_key(format="DER", pkcs=8))
    return VAULT_VERSION + salt + nonce + tag + encrypted


def unlock_identity(blob, secret, binding):
    if not 100 < len(blob) < 4096 or blob[:4] != VAULT_VERSION:
        raise CryptoError("The local identity vault format is invalid.")
    salt, nonce, tag, encrypted = blob[4:20], blob[20:32], blob[32:48], blob[48:]
    derived = scrypt(secret, salt, 32, N=SCRYPT_N, r=8, p=1)
    cipher = AES.new(derived, AES.MODE_GCM, nonce=nonce)
    cipher.update(VAULT_VERSION + binding)
    try:
        key = RSA.import_key(cipher.decrypt_and_verify(encrypted, tag))
        if not key.has_private() or key.size_in_bits() != BITS or key.e != 65537:
            raise ValueError
    except (ValueError, TypeError, IndexError) as exc:
        raise CryptoError("The vault passphrase is incorrect or the identity vault is damaged.") from exc
    return key
