"""Authenticated streaming encryption for reports and evidence files."""

import os
import tempfile
from typing import Any, BinaryIO

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.exceptions import InvalidTag

MAGIC = b"JESUR-ENC-1\x00"
SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
CHUNK_SIZE = 1024 * 1024


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    if not passphrase:
        raise ValueError("Encryption passphrase must not be empty")
    return Scrypt(salt=salt, length=32, n=2**14, r=8, p=1).derive(
        passphrase.encode("utf-8")
    )


def _copy_transformed(source: BinaryIO, destination: BinaryIO, transform: Any) -> None:
    while True:
        chunk = source.read(CHUNK_SIZE)
        if not chunk:
            break
        destination.write(transform.update(chunk))


def encrypt_file(path: str, passphrase: str, *, remove_source: bool = True) -> str:
    """Encrypt a file with AES-256-GCM and atomically publish ``.jesurenc``."""
    source_path = os.path.abspath(path)
    destination = f"{source_path}.jesurenc"
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    encryptor = Cipher(algorithms.AES(_derive_key(passphrase, salt)), modes.GCM(nonce)).encryptor()
    fd, temp_path = tempfile.mkstemp(prefix=".jesur-encrypted-", dir=os.path.dirname(source_path))
    fd_open = True
    try:
        with open(source_path, "rb") as source, os.fdopen(fd, "wb") as output:
            fd_open = False
            output.write(MAGIC)
            output.write(salt)
            output.write(nonce)
            _copy_transformed(source, output, encryptor)
            output.write(encryptor.finalize())
            output.write(encryptor.tag)
        os.replace(temp_path, destination)
        if remove_source:
            os.unlink(source_path)
        return destination
    finally:
        if fd_open:
            os.close(fd)
        try:
            os.unlink(temp_path)
        except FileNotFoundError:
            pass


def decrypt_file(path: str, destination: str, passphrase: str) -> str:
    """Decrypt an encrypted JESUR file and reject modified ciphertext."""
    source_path = os.path.abspath(path)
    destination_path = os.path.abspath(destination)
    destination_dir = os.path.dirname(destination_path)
    if not os.path.isdir(destination_dir):
        raise ValueError(f"Decrypt destination directory does not exist: {destination_dir}")
    total_size = os.path.getsize(source_path)
    header_size = len(MAGIC) + SALT_SIZE + NONCE_SIZE
    if total_size < header_size + TAG_SIZE:
        raise ValueError("Encrypted file is truncated")
    fd, temp_path = tempfile.mkstemp(
        prefix=".jesur-decrypted-", dir=destination_dir
    )
    fd_open = True
    try:
        with open(source_path, "rb") as source:
            if source.read(len(MAGIC)) != MAGIC:
                raise ValueError("Not a JESUR encrypted file")
            salt = source.read(SALT_SIZE)
            nonce = source.read(NONCE_SIZE)
            source.seek(-TAG_SIZE, os.SEEK_END)
            tag = source.read(TAG_SIZE)
            source.seek(header_size)
            remaining = total_size - header_size - TAG_SIZE
            decryptor = Cipher(
                algorithms.AES(_derive_key(passphrase, salt)), modes.GCM(nonce, tag)
            ).decryptor()
            with os.fdopen(fd, "wb") as output:
                fd_open = False
                while remaining:
                    chunk = source.read(min(CHUNK_SIZE, remaining))
                    if not chunk:
                        raise ValueError("Encrypted file is truncated")
                    remaining -= len(chunk)
                    output.write(decryptor.update(chunk))
                try:
                    output.write(decryptor.finalize())
                except InvalidTag as e:
                    raise ValueError('Incorrect passphrase or modified encrypted file') from e
        os.replace(temp_path, destination_path)
        return destination_path
    finally:
        if fd_open:
            os.close(fd)
        try:
            os.unlink(temp_path)
        except FileNotFoundError:
            pass
