"""Connection-pool resource and credential-isolation tests."""

import hashlib
import hmac

from jesur.core import connection
from jesur.core.context import shutdown_flag


def test_failed_connection_is_closed_and_releases_capacity(monkeypatch):
    created = []

    class FakeSMBConnection:
        def __init__(self, *args, **kwargs):
            self.closed = False
            created.append(self)

        def connect(self, *args, **kwargs):
            return False

        def close(self):
            self.closed = True

    monkeypatch.setattr(connection, "SMBConnection", FakeSMBConnection)
    shutdown_flag.clear()
    pool = connection.SMBConnectionPool(max_connections=1)

    assert pool.get_connection("192.0.2.1", "user", "secret", "D", True) is None
    assert created[0].closed is True
    assert pool.connection_semaphore.acquire(blocking=False) is True
    pool.connection_semaphore.release()


def test_connection_key_does_not_expose_password_or_hash_prefixes():
    pool = connection.SMBConnectionPool(max_connections=1)
    password_key = pool._create_connection_key(
        "192.0.2.1", "user", "SuperSecret", "DOMAIN"
    )
    hash_key = pool._create_connection_key(
        "192.0.2.1",
        "user",
        "",
        "DOMAIN",
        "a" * 32,
        "b" * 32,
    )

    assert "SuperSecret" not in password_key
    assert "aaaaaaaa" not in hash_key
    assert "bbbbbbbb" not in hash_key


def test_hmac_compat_accepts_missing_or_none_digestmod():
    # Python 3.8+ raises without digestmod; Jesur must keep pysmb usable.
    digest = hmac.new(b"key", b"message").hexdigest()
    assert digest == hmac.new(b"key", b"message", digestmod=hashlib.md5).hexdigest()
    assert hmac.new(b"key", b"message", None).hexdigest() == digest


def test_ntlm_v2_password_and_hash_paths_agree():
    password = "cumakurt"
    user = "cmk"
    domain = "WORKGROUP"
    server_challenge = b"\x11" * 8
    server_info = b"\x02\x00" + b"\x00" * 10
    client_challenge = b"\x22" * 8

    from_password = connection._ntlm_v2_challenge_response(
        connection._nt_hash_from_password(password),
        user,
        server_challenge,
        server_info,
        domain=domain,
        client_challenge=client_challenge,
    )
    nt_hash = connection._nt_hash_from_password(password)
    lm_nt = f"{'0' * 32}:{nt_hash.hex()}"
    parsed = connection._parse_lm_nt_hash_password(lm_nt)
    assert parsed == nt_hash
    from_hash = connection._ntlm_v2_challenge_response(
        parsed,
        user,
        server_challenge,
        server_info,
        domain=domain,
        client_challenge=client_challenge,
    )
    assert from_password == from_hash
    assert len(from_password[0]) > 16
