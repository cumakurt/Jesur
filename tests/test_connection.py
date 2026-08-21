"""Connection-pool resource and credential-isolation tests."""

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
