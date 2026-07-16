"""
crypto.py

Password-based encryption for captured PCAP files

Protects sensitive capture files at rest. A password is stretched into a
256-bit key with PBKDF2-HMAC-SHA256, and the file is sealed with
AES-256-GCM, which provides both confidentiality and integrity (a tampered
or wrong-password file fails to decrypt rather than returning garbage).
This addresses the accidental-disclosure and compliance concerns that come
with storing raw network traffic on disk.

Encrypted file layout:
  MAGIC(8) | salt(16) | nonce(12) | ciphertext+tag

Key exports:
  encrypt_pcap() - Encrypt a file to a .enc output with a password
  decrypt_pcap() - Decrypt a .enc file back to plaintext with the password
  password_problems() - Return reasons a password is too weak (empty if strong)
  PcapCryptoError / WeakPasswordError / DecryptionError - Crypto error types

Connects to:
  exceptions.py - errors inherit from NetAnalError
  main.py - invoked by the encrypt and decrypt commands
"""

from __future__ import annotations

import os
from pathlib import Path

from netanal.exceptions import NetAnalError

MAGIC = b"NETANAL1"
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32  # AES-256
PBKDF2_ITERATIONS = 200_000
MIN_PASSWORD_LENGTH = 12


class PcapCryptoError(NetAnalError):
    """
    Base class for PCAP encryption errors
    """


class WeakPasswordError(PcapCryptoError):
    """
    The supplied password does not meet strength requirements
    """


class DecryptionError(PcapCryptoError):
    """
    Decryption failed (wrong password or corrupted/tampered file)
    """


def _require_cryptography():  # type: ignore[no-untyped-def]
    """
    Import the cryptography primitives, with a helpful error if missing
    """
    try:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    except ImportError as exc:  # pragma: no cover - depends on environment
        raise PcapCryptoError(
            "The 'cryptography' package is required for PCAP encryption. "
            "Install it with: pip install cryptography"
        ) from exc
    return hashes, AESGCM, PBKDF2HMAC


def password_problems(password: str) -> list[str]:
    """
    Return a list of reasons the password is too weak

    A strong password is at least MIN_PASSWORD_LENGTH characters and uses at
    least three of: lowercase, uppercase, digits, symbols. An empty list
    means the password is acceptable.
    """
    problems: list[str] = []
    if len(password) < MIN_PASSWORD_LENGTH:
        problems.append(
            f"must be at least {MIN_PASSWORD_LENGTH} characters"
        )

    classes = sum(
        [
            any(c.islower() for c in password),
            any(c.isupper() for c in password),
            any(c.isdigit() for c in password),
            any(not c.isalnum() for c in password),
        ]
    )
    if classes < 3:
        problems.append(
            "must mix at least three of lowercase, uppercase, digits, symbols"
        )
    return problems


def _derive_key(password: str, salt: bytes):  # type: ignore[no-untyped-def]
    """
    Stretch a password into a 256-bit key with PBKDF2-HMAC-SHA256
    """
    hashes, _, pbkdf2 = _require_cryptography()
    kdf = pbkdf2(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_pcap(
    filepath: Path,
    password: str,
    output: Path | None = None,
    *,
    enforce_strength: bool = True,
) -> Path:
    """
    Encrypt a file with AES-256-GCM and a password-derived key

    Returns the path of the encrypted output (``<filepath>.enc`` by
    default). Raises WeakPasswordError when enforce_strength is set and the
    password is too weak.
    """
    if enforce_strength:
        problems = password_problems(password)
        if problems:
            raise WeakPasswordError("Weak password: " + "; ".join(problems))

    if not filepath.exists():
        raise PcapCryptoError(f"File not found: {filepath}")

    _, aesgcm_cls, _ = _require_cryptography()

    plaintext = filepath.read_bytes()
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = _derive_key(password, salt)

    ciphertext = aesgcm_cls(key).encrypt(nonce, plaintext, MAGIC)

    if output is None:
        output = filepath.with_suffix(filepath.suffix + ".enc")

    output.write_bytes(MAGIC + salt + nonce + ciphertext)
    return output


def decrypt_pcap(
    filepath: Path,
    password: str,
    output: Path | None = None,
) -> Path:
    """
    Decrypt a file produced by encrypt_pcap back to plaintext

    Returns the path of the decrypted output. Raises DecryptionError when
    the password is wrong or the file has been tampered with, and
    PcapCryptoError when the file is not in the expected format.
    """
    _, aesgcm_cls, _ = _require_cryptography()

    blob = filepath.read_bytes()
    header_len = len(MAGIC) + SALT_SIZE + NONCE_SIZE
    if len(blob) < header_len or blob[: len(MAGIC)] != MAGIC:
        raise PcapCryptoError(f"Not a netanal-encrypted file: {filepath}")

    salt = blob[len(MAGIC): len(MAGIC) + SALT_SIZE]
    nonce = blob[len(MAGIC) + SALT_SIZE: header_len]
    ciphertext = blob[header_len:]

    key = _derive_key(password, salt)

    try:
        plaintext = aesgcm_cls(key).decrypt(nonce, ciphertext, MAGIC)
    except Exception as exc:  # cryptography raises InvalidTag on bad key/data
        raise DecryptionError(
            "Decryption failed: wrong password or corrupted file"
        ) from exc

    if output is None:
        if filepath.suffix == ".enc":
            output = filepath.with_suffix("")
        else:
            output = filepath.with_suffix(filepath.suffix + ".dec")

    output.write_bytes(plaintext)
    return output


__all__ = [
    "DecryptionError",
    "MIN_PASSWORD_LENGTH",
    "PcapCryptoError",
    "WeakPasswordError",
    "decrypt_pcap",
    "encrypt_pcap",
    "password_problems",
]
