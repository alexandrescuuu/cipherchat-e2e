import base64
import json
import os
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

NONCE_SIZE = 12


class E2ESession:
    """Manages X25519 ECDH key exchange and AES-256-GCM session encryption."""

    def __init__(self, private_key: X25519PrivateKey | None = None):
        self._private_key = private_key or X25519PrivateKey.generate()
        self.public_key_bytes = self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self._aesgcm: AESGCM | None = None

    @property
    def public_key_b64(self) -> str:
        return base64.b64encode(self.public_key_bytes).decode("ascii")

    @property
    def is_established(self) -> bool:
        return self._aesgcm is not None

    def derive_shared_key(self, peer_public_key_b64: str) -> None:
        peer_bytes = base64.b64decode(peer_public_key_b64)
        peer_pub = X25519PublicKey.from_public_bytes(peer_bytes)
        shared_secret = self._private_key.exchange(peer_pub)

        derived_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"cipherchat-e2e-v1",
        ).derive(shared_secret)
        self._aesgcm = AESGCM(derived_key)

    def encrypt_message(self, plaintext: str) -> dict:
        if not self._aesgcm:
            raise RuntimeError("Shared session key not established yet.")
        nonce = os.urandom(NONCE_SIZE)
        ct = self._aesgcm.encrypt(nonce, plaintext.encode("utf-8"), b"cipherchat-msg")
        return {
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ct).decode("ascii"),
        }

    def decrypt_message(self, nonce_b64: str, ciphertext_b64: str) -> str:
        if not self._aesgcm:
            raise RuntimeError("Shared session key not established yet.")
        nonce = base64.b64decode(nonce_b64)
        ct = base64.b64decode(ciphertext_b64)
        pt = self._aesgcm.decrypt(nonce, ct, b"cipherchat-msg")
        return pt.decode("utf-8")


def encode_packet(payload: dict) -> bytes:
    return (json.dumps(payload) + "\n").encode("utf-8")


def decode_packet(raw_line: bytes) -> dict:
    return json.loads(raw_line.decode("utf-8").strip())
