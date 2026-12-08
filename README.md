# CipherChat E2E

![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)

![Key Exchange](https://img.shields.io/badge/Key_Exchange-Diffie--Hellman-blue?style=for-the-badge)

![KDF](https://img.shields.io/badge/KDF-PBKDF2-purple?style=for-the-badge)

![Encryption](https://img.shields.io/badge/Encryption-AES--256-green?style=for-the-badge)

A zero-trust, end-to-end encrypted terminal chat system built on Python `asyncio`. The central relay server routes opaque ciphertext frames and public keys without ever having access to plaintext messages or session secrets.

---

## Key Features

- **Ephemeral Elliptic Curve Diffie-Hellman (`X25519`):** Clients generate fresh Curve25519 keypairs on startup and perform pairwise ECDH handshakes upon peer discovery.
- **Cryptographic Key Derivation (`HKDF-SHA256`):** Derives isolated 256-bit symmetric session keys from raw ECDH shared secrets.
- **Authenticated Encryption (`AES-256-GCM`):** Encrypts every message with a fresh 96-bit CSPRNG nonce and Associated Data (`cipherchat-msg`), rejecting tampered packets.
- **Zero-Trust Relay Server:** Built with non-blocking `asyncio` TCP streams; logs only encrypted base64 payloads in transit.

---

## Handshake & Encryption Flow

    Client A (Alice)                   Zero-Trust Relay                   Client B (Bob)
          │                                   │                                   │
          │──── HELLO (PubKey_A) ────────────►│                                   │
          │                                   │◄─────────── HELLO (PubKey_B) ─────│
          │◄─── PEER_KEY (PubKey_B) ──────────│──────────── PEER_KEY (PubKey_A) ─►│
          │                                   │                                   │
    [ECDH(Priv_A, Pub_B)]                     │                     [ECDH(Priv_B, Pub_A)]
    [HKDF-SHA256 -> K_AB]                     │                     [HKDF-SHA256 -> K_AB]
          │                                   │                                   │
          │──── AES-GCM(K_AB, "Hello") ──────►│──── Opaque Ciphertext ───────────►│

---

## Project Structure

    cipherchat-e2e/
    ├── src/
    │   ├── __init__.py
    │   ├── protocol.py       # X25519 ECDH, HKDF-SHA256 & AES-256-GCM packet framing
    │   ├── server.py         # Asynchronous zero-trust TCP relay server
    │   └── client.py         terminal client
    ├── tests/
    │   └── test_protocol.py  # Pytest suite verifying handshake & tamper detection
    ├── requirements.txt
    └── README.md

---


