import stat

import pytest

from jesur.utils.encryption import MAGIC, decrypt_file, encrypt_file


def test_encryption_roundtrip_is_authenticated_and_owner_only(tmp_path):
    source = tmp_path / "report.json"
    source.write_bytes(b'{"secret":"value"}')

    encrypted = encrypt_file(str(source), "correct horse battery staple")

    encrypted_path = tmp_path / "report.json.jesurenc"
    assert encrypted == str(encrypted_path)
    assert not source.exists()
    assert encrypted_path.read_bytes().startswith(MAGIC)
    assert stat.S_IMODE(encrypted_path.stat().st_mode) == 0o600

    destination = tmp_path / "restored.json"
    assert decrypt_file(encrypted, str(destination), "correct horse battery staple") == str(destination)
    assert destination.read_bytes() == b'{"secret":"value"}'
    assert stat.S_IMODE(destination.stat().st_mode) == 0o600


def test_decryption_rejects_wrong_passphrase_without_publishing_output(tmp_path):
    source = tmp_path / "evidence.bin"
    source.write_bytes(b"sensitive evidence")
    encrypted = encrypt_file(str(source), "right passphrase")
    destination = tmp_path / "wrong.bin"

    with pytest.raises(ValueError, match="Incorrect passphrase or modified"):
        decrypt_file(encrypted, str(destination), "wrong passphrase")

    assert not destination.exists()


def test_decryption_rejects_tampered_ciphertext(tmp_path):
    source = tmp_path / "evidence.bin"
    source.write_bytes(b"sensitive evidence")
    encrypted = encrypt_file(str(source), "passphrase")
    encrypted_path = tmp_path / "evidence.bin.jesurenc"
    payload = bytearray(encrypted_path.read_bytes())
    payload[len(MAGIC) + 20] ^= 0x01
    encrypted_path.write_bytes(payload)

    with pytest.raises(ValueError, match="Incorrect passphrase or modified"):
        decrypt_file(encrypted, str(tmp_path / "restored.bin"), "passphrase")
