import pytest
from Crypto.PublicKey import RSA
from Crypto.Signature import pss

from secureconnect import crypto, protocol as wire
from secureconnect.tls import endpoint


@pytest.fixture
def sample(identities):
    return crypto.seal("hello Ω 🙂\nwith a second line", "alice", "bob", identities["alice"], identities["bob"].public_key())


def test_hybrid_round_trip_from_both_sides(identities, sample):
    a, b, c = (identities[name] for name in ("alice", "bob", "charlie"))
    assert crypto.open_message(sample, "alice", "bob", a, b.public_key()) == "hello Ω 🙂\nwith a second line"
    assert crypto.open_message(sample, "bob", "alice", b, a.public_key()) == "hello Ω 🙂\nwith a second line"
    with pytest.raises(crypto.CryptoError):
        crypto.open_message(sample, "bob", "alice", c, a.public_key())
    with pytest.raises(crypto.CryptoError):
        crypto.open_message(sample, "charlie", "alice", c, a.public_key())
    another = crypto.seal("hello Ω 🙂\nwith a second line", "alice", "bob", a, b.public_key())
    assert sample["id"] != another["id"]
    assert sample["nonce"] != another["nonce"]
    assert sample["ciphertext"] != another["ciphertext"]
    assert b"hello" not in wire.canonical(sample)


@pytest.mark.parametrize("field", ["nonce", "ciphertext", "tag", "to_recipient", "to_sender", "signature", "created"])
def test_tampered_envelopes_rejected(identities, sample, field):
    sample[field] = ("2001-01-01T00:00:00.000+00:00" if field == "created" else
                     ("A" if sample[field][0] != "A" else "B") + sample[field][1:])
    with pytest.raises(crypto.CryptoError):
        crypto.open_message(sample, "bob", "alice", identities["bob"], identities["alice"].public_key())


def test_gcm_rejects_bad_tag_even_with_valid_signature(identities, sample):
    sample["tag"] = wire.encode(bytes(16))
    alice = identities["alice"]
    sample["signature"] = wire.encode(pss.new(alice).sign(crypto._message_digest(sample)))
    crypto.verify_envelope(sample, alice, identities["bob"])
    with pytest.raises(crypto.CryptoError, match="decryption or authentication"):
        crypto.open_message(sample, "bob", "alice", identities["bob"], alice.public_key())


def test_identity_encoding_and_registration_proof(identities):
    key = identities["alice"]
    assert crypto.key_fingerprint(crypto.public_key(crypto.public_bytes(key))) == crypto.key_fingerprint(key)
    for invalid in (b"invalid RSA", key.export_key(format="DER"), crypto.public_bytes(RSA.generate(2048))):
        with pytest.raises(crypto.CryptoError):
            crypto.public_key(invalid)
    challenge = bytes(range(32))
    proof = crypto.sign_auth("register", "alice", challenge, key)
    crypto.verify_auth("register", "alice", challenge, key.public_key(), proof)
    with pytest.raises(crypto.CryptoError):
        crypto.verify_auth("login", "alice", challenge, key.public_key(), proof)
    with pytest.raises(crypto.CryptoError):
        crypto.verify_auth("register", "alice", challenge[::-1], key.public_key(), proof)


def test_vault_wrong_passphrase_tamper_and_profile_binding(identities):
    key = identities["alice"]
    phrase = b"a separate vault passphrase"
    binding = b"relay and username"
    vault = crypto.lock_identity(key, phrase, binding)
    assert key.export_key(format="DER") not in vault
    unlocked = crypto.unlock_identity(vault, phrase, binding)
    assert unlocked.d == key.d
    for blob, password, scope in ((vault, b"incorrect password", binding), (vault, phrase, b"wrong profile"),
                                  (vault[:-1] + bytes([vault[-1] ^ 1]), phrase, binding)):
        with pytest.raises(crypto.CryptoError):
            crypto.unlock_identity(blob, password, scope)


@pytest.mark.parametrize("url", ["ws://localhost:8765", "wss://name:0", "wss://name/chat", "wss://user@name"])
def test_wss_only(url):
    with pytest.raises(ValueError):
        endpoint(url)


def test_duplicate_fields_and_text_size(identities):
    with pytest.raises(wire.ProtocolError):
        wire.parse('{"sender":"alice","sender":"charlie"}')
    with pytest.raises(wire.ProtocolError):
        crypto.seal("é" * 2049, "alice", "bob", identities["alice"], identities["bob"].public_key())
