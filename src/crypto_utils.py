"""Cryptographic utilities using AES-256-GCM (cryptography library)."""

import base64
import os
from typing import Dict, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AES_KEY_SIZE = 32       # 256 bits
GCM_NONCE_SIZE = 12     # 96 bits (NIST recommended for GCM)


def generate_aes256_key() -> bytes:
    """Generate a cryptographically secure random 256-bit AES key."""
    return os.urandom(AES_KEY_SIZE)


def key_fingerprint(key: bytes) -> str:
    """Return a short hex fingerprint of a key for readable logging."""
    return key[:4].hex().upper()


def encrypt_aes_gcm(
    key: bytes,
    plaintext: bytes,
    aad: Optional[bytes] = None,
) -> Dict[str, str]:
    """Encrypt plaintext with AES-256-GCM and return base64-encoded bundle."""
    if len(key) != AES_KEY_SIZE:
        raise ValueError(f"Expected {AES_KEY_SIZE}-byte key, got {len(key)} bytes")
    nonce = os.urandom(GCM_NONCE_SIZE)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, aad)
    return {
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        "aad": base64.b64encode(aad).decode("ascii") if aad else "",
    }


def decrypt_aes_gcm(key: bytes, bundle: Dict[str, str]) -> bytes:
    """Decrypt an AES-256-GCM bundle. Raises InvalidTag on wrong key or tampering."""
    if len(key) != AES_KEY_SIZE:
        raise ValueError(f"Expected {AES_KEY_SIZE}-byte key, got {len(key)} bytes")
    nonce = base64.b64decode(bundle["nonce"])
    ciphertext = base64.b64decode(bundle["ciphertext"])
    aad_b64 = bundle.get("aad", "")
    aad = base64.b64decode(aad_b64) if aad_b64 else None
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, aad)


def wrap_key(kek: bytes, target_key: bytes, context: str = "") -> Dict[str, str]:
    """Encrypt (wrap) a 256-bit key under a Key Encryption Key (KEK) using AES-256-GCM."""
    aad = context.encode("utf-8") if context else None
    return encrypt_aes_gcm(kek, target_key, aad=aad)


def unwrap_key(kek: bytes, bundle: Dict[str, str]) -> bytes:
    """Decrypt (unwrap) a 256-bit key under a KEK. Raises InvalidTag on failure."""
    return decrypt_aes_gcm(kek, bundle)


__all__ = [
    "AES_KEY_SIZE",
    "GCM_NONCE_SIZE",
    "InvalidTag",
    "generate_aes256_key",
    "key_fingerprint",
    "encrypt_aes_gcm",
    "decrypt_aes_gcm",
    "wrap_key",
    "unwrap_key",
]
