"""SMB mutation and evidence-download safety tests."""

import os
import stat

from jesur.core import connection, context, scanner
from jesur.core.budget import ScanBudget


class PermissionConnection:
    def __init__(self):
        self.stored_paths = []
        self.deleted_paths = []

    def listPath(self, *args, **kwargs):
        return []

    def storeFile(self, share, path, file_obj, **kwargs):
        assert file_obj.read() == b"test"
        self.stored_paths.append(path)

    def deleteFiles(self, share, path, **kwargs):
        self.deleted_paths.append(path)


def test_write_permission_probe_uses_unique_nonlegacy_name():
    conn = PermissionConnection()
    stats = {"readable_shares": 0, "writable_shares": 0}

    permissions = scanner.check_share_permissions(conn, "DATA", stats)

    assert permissions == {"read": True, "write": True}
    assert len(conn.stored_paths) == 1
    assert conn.stored_paths[0].startswith("/__jesur_write_test_")
    assert conn.stored_paths[0] != "/__jesur_test.tmp"
    assert conn.deleted_paths and set(conn.deleted_paths) == set(conn.stored_paths)


def test_complete_content_is_saved_atomically_without_second_smb_read(tmp_path):
    class NoDirectReadConnection:
        def retrieveFile(self, *args, **kwargs):
            raise AssertionError("complete pre-read content should be reused")

    context.output_dir = str(tmp_path)
    context.shutdown_flag.clear()
    relative = scanner.download_file_with_fallback(
        NoDirectReadConnection(),
        "DATA",
        "passwords.txt",
        "192.0.2.1",
        file_size=5,
        content=b"hello",
    )

    output = tmp_path / "out_download" / relative
    assert output.read_bytes() == b"hello"
    assert stat.S_IMODE(output.stat().st_mode) == 0o600


def test_partial_download_is_never_published_as_complete(tmp_path, monkeypatch):
    class PartialConnection:
        direct_calls = 0

        def retrieveFile(self, share, path, output, **kwargs):
            self.direct_calls += 1
            output.write(b"abc")
            return 0, 3

        def retrieveFileFromOffset(self, share, path, output, *args, **kwargs):
            output.write(b"abc")
            return 0, 3

    monkeypatch.setattr(connection, "sleep", lambda _seconds: None)
    context.output_dir = str(tmp_path)
    context.shutdown_flag.clear()
    conn = PartialConnection()

    relative = scanner.download_file_with_fallback(
        conn, "DATA", "passwords.txt", "192.0.2.2", file_size=5
    )

    expected, _ = scanner._get_safe_output_path(
        "passwords.txt", "DATA", "192.0.2.2"
    )
    assert relative is None
    assert conn.direct_calls == 3
    assert not os.path.exists(expected)


def test_incomplete_existing_file_is_replaced(tmp_path):
    class FullConnection:
        def retrieveFile(self, share, path, output, **kwargs):
            output.write(b"hello")
            return 0, 5

    context.output_dir = str(tmp_path)
    context.shutdown_flag.clear()
    output_path, expected_relative = scanner._get_safe_output_path(
        "passwords.txt", "DATA", "192.0.2.3"
    )
    with open(output_path, "wb") as output:
        output.write(b"x")

    relative = scanner.download_file_with_fallback(
        FullConnection(), "DATA", "passwords.txt", "192.0.2.3", file_size=5
    )

    assert relative == expected_relative
    with open(output_path, "rb") as output:
        assert output.read() == b"hello"


def test_global_read_budget_caps_remote_bytes():
    class ChunkConnection:
        requested = []

        def retrieveFileFromOffset(self, share, path, output, offset, length, **kwargs):
            self.requested.append(length)
            output.write(b"x" * length)

    context.shutdown_flag.clear()
    context.scan_filters = {"max_read_bytes": 100}
    context.scan_budget = ScanBudget(max_read_bytes=5)
    conn = ChunkConnection()
    try:
        content = scanner.read_file_content(conn, "DATA", "file.txt", chunk_size=4)
    finally:
        context.scan_budget = None

    assert content == b"xxxxx"
    assert conn.requested == [4, 1]


def test_global_download_budget_is_all_or_nothing(tmp_path):
    class NoRemoteReadConnection:
        def retrieveFile(self, *args, **kwargs):
            raise AssertionError("budget rejection must happen before remote I/O")

    context.output_dir = str(tmp_path)
    context.shutdown_flag.clear()
    context.scan_budget = ScanBudget(max_download_bytes=4)
    try:
        downloaded = scanner.download_file_with_fallback(
            NoRemoteReadConnection(),
            "DATA",
            "evidence.txt",
            "192.0.2.10",
            file_size=5,
            content=b"hello",
        )
    finally:
        context.scan_budget = None

    assert downloaded is None
    assert not list((tmp_path / "out_download").rglob("*evidence*"))


def test_smb_security_metadata_flags_legacy_authentication():
    class LegacyConnection:
        isUsingSMB2 = True
        security_mode = 0x01
        is_signing_active = False
        use_ntlm_v2 = False

    metadata = scanner._connection_security_metadata(
        LegacyConnection(), "192.0.2.20", 445
    )

    assert metadata["protocol"] == "SMB2+"
    assert metadata["ntlm_version"] == "NTLMv1"
    assert metadata["risk"] == "high"


def test_scan_share_processes_files_before_nested_directories():
    listed_paths = []

    class FakeEntry:
        def __init__(self, name, is_dir, size=32):
            self.filename = name
            self.isDirectory = is_dir
            self.file_size = size
            self.create_time = None
            self.last_write_time = None

    class OrderConnection:
        def listPath(self, share, path, **kwargs):
            listed_paths.append(path or "")
            if path in ("", "/"):
                return [
                    FakeEntry(".", True),
                    FakeEntry("..", True),
                    FakeEntry("AppData", True),
                    FakeEntry("NTUSER.DAT", False, 64),
                ]
            return [FakeEntry(".", True), FakeEntry("..", True)]

        def retrieveFileFromOffset(self, *args, **kwargs):
            return 0

    context.shutdown_flag.clear()
    context.scan_filters = {
        "download_policy": "none",
        "max_size": 10 * 1024 * 1024,
        "max_read_bytes": 1024,
    }
    stats = {
        "files_scanned": 0,
        "sensitive_files_found": 0,
        "sensitive_content_found": 0,
        "bytes_read": 0,
        "files_downloaded": 0,
    }
    results = []
    files = []
    scanner.scan_share(OrderConnection(), "Users", "/", "192.0.2.30", stats, results, files)

    assert listed_paths[0] == ""
    assert files and files[0]["path"] == "NTUSER.DAT"
    assert any(item.get("file_type") == "Windows Registry Hive" for item in results)
    assert "AppData" in listed_paths
    assert listed_paths.index("AppData") > listed_paths.index("")


def test_scan_host_propagates_authentication_failure_without_password(monkeypatch):
    class RejectingPool:
        def get_connection(self, *args, **kwargs):
            return None

    monkeypatch.setattr(scanner, "check_port", lambda *args, **kwargs: True)
    monkeypatch.setattr(scanner, "connection_pool", RejectingPool())
    context.shutdown_flag.clear()

    result = scanner.scan_host(
        "192.0.2.40",
        username="analyst",
        password="do-not-expose",
        domain="WORKGROUP",
    )

    assert result["auth_failed"] is True
    assert result["error"] == "Failed to authenticate as analyst@WORKGROUP"
    assert "do-not-expose" not in result["error"]
