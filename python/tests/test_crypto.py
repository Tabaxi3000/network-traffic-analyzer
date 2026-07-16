"""
test_crypto.py

Tests for password-based PCAP encryption

Covers the encrypt/decrypt round-trip, rejection of wrong passwords and
tampered ciphertext (AES-GCM authentication), password-strength enforcement,
and the .enc suffix handling.

Connects to:
  crypto.py - encrypt_pcap, decrypt_pcap, password_problems under test
"""

import pytest

from netanal.crypto import (
    DecryptionError,
    WeakPasswordError,
    decrypt_pcap,
    encrypt_pcap,
    password_problems,
)

STRONG = "Str0ng-Passw0rd!"


class TestRoundTrip:
    """
    Tests for encrypt/decrypt round-trips
    """
    def test_roundtrip_restores_original(self, tmp_path):
        src = tmp_path / "capture.pcap"
        payload = b"\xde\xad\xbe\xef" * 1024
        src.write_bytes(payload)

        enc = encrypt_pcap(src, STRONG)
        assert enc == tmp_path / "capture.pcap.enc"
        assert enc.read_bytes() != payload  # actually encrypted

        dec = decrypt_pcap(enc, STRONG, output=tmp_path / "out.pcap")
        assert dec.read_bytes() == payload

    def test_default_decrypt_strips_enc_suffix(self, tmp_path):
        src = tmp_path / "capture.pcap"
        src.write_bytes(b"hello world payload")
        enc = encrypt_pcap(src, STRONG)
        src.unlink()
        dec = decrypt_pcap(enc, STRONG)
        assert dec == tmp_path / "capture.pcap"
        assert dec.read_bytes() == b"hello world payload"


class TestSecurity:
    """
    Tests for authentication and password strength
    """
    def test_wrong_password_rejected(self, tmp_path):
        src = tmp_path / "capture.pcap"
        src.write_bytes(b"secret traffic bytes")
        enc = encrypt_pcap(src, STRONG)
        with pytest.raises(DecryptionError):
            decrypt_pcap(enc, "Wr0ng-Passw0rd!", output=tmp_path / "x.pcap")

    def test_tampered_ciphertext_rejected(self, tmp_path):
        src = tmp_path / "capture.pcap"
        src.write_bytes(b"secret traffic bytes")
        enc = encrypt_pcap(src, STRONG)
        blob = bytearray(enc.read_bytes())
        blob[-1] ^= 0xFF  # flip a bit in the tag/ciphertext
        enc.write_bytes(bytes(blob))
        with pytest.raises(DecryptionError):
            decrypt_pcap(enc, STRONG, output=tmp_path / "x.pcap")

    def test_weak_password_rejected(self, tmp_path):
        src = tmp_path / "capture.pcap"
        src.write_bytes(b"data")
        with pytest.raises(WeakPasswordError):
            encrypt_pcap(src, "short")

    def test_allow_weak_bypasses_strength(self, tmp_path):
        src = tmp_path / "capture.pcap"
        src.write_bytes(b"data")
        enc = encrypt_pcap(src, "weak", enforce_strength=False)
        dec = decrypt_pcap(enc, "weak", output=tmp_path / "out")
        assert dec.read_bytes() == b"data"


class TestPasswordProblems:
    """
    Tests for the password strength checker
    """
    def test_strong_password_has_no_problems(self):
        assert password_problems(STRONG) == []

    def test_short_password_flagged(self):
        assert any("12 characters" in p for p in password_problems("Ab1!"))

    def test_low_variety_flagged(self):
        assert any("three" in p for p in password_problems("aaaaaaaaaaaaaaaa"))
