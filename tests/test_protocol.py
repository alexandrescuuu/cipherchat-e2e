import pytest
from cryptography.exceptions import InvalidTag
from src.protocol import E2ESession


def test_x25519_ecdh_and_aes_gcm():
    alice = E2ESession()
    bob = E2ESession()

    alice.derive_shared_key(bob.public_key_b64)
    bob.derive_shared_key(alice.public_key_b64)

    assert alice.is_established
    assert bob.is_established

    packet = alice.encrypt_message("Zero-trust message!")
    assert "Zero-trust" not in packet["ciphertext"]
    assert bob.decrypt_message(packet["nonce"], packet["ciphertext"]) == "Zero-trust message!"


def test_ciphertext_tampering_rejected():
    alice = E2ESession()
    bob = E2ESession()
    alice.derive_shared_key(bob.public_key_b64)
    bob.derive_shared_key(alice.public_key_b64)

    packet = alice.encrypt_message("Authentic payload")
    tampered_ct = packet["ciphertext"][:-4] + "AAAA"

    with pytest.raises(InvalidTag):
        bob.decrypt_message(packet["nonce"], tampered_ct)
