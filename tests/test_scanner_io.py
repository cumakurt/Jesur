"""SMB mutation and evidence-download safety tests."""

import os
import stat
import threading
from types import SimpleNamespace

import pytest
from smb.smb_structs import ProtocolError

from jesur.core import connection, context, scanner
from jesur.core.budget import ScanBudget
from jesur.utils import logger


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


def test_content_read_retries_same_offset_without_duplicate_bytes(monkeypatch):
    class TransientConnection:
        calls = []

        def retrieveFileFromOffset(self, share, path, output, offset, length, **kwargs):
            self.calls.append((offset, length))
            if len(self.calls) == 2:
                output.write(b"discard-me")
                raise TimeoutError("temporary timeout")
            output.write(b"abcdefgh"[offset:offset + length])

    monkeypatch.setattr(scanner.time, "sleep", lambda _seconds: None)
    context.shutdown_flag.clear()
    context.scan_filters = {"max_read_bytes": 8}
    context.scan_budget = None
    conn = TransientConnection()

    content = scanner.read_file_content(
        conn, "DATA", "file.txt", chunk_size=4, file_size=8
    )

    assert content == b"abcdefgh"
    assert conn.calls == [(0, 4), (4, 4), (4, 4)]


def test_content_read_discards_partial_data_after_persistent_failure(monkeypatch):
    class FailingConnection:
        calls = []

        def retrieveFileFromOffset(self, share, path, output, offset, length, **kwargs):
            self.calls.append((offset, length))
            if offset == 0:
                output.write(b"abcd")
                return
            output.write(b"partial-attempt")
            raise ConnectionError("link dropped")

    monkeypatch.setattr(scanner.time, "sleep", lambda _seconds: None)
    context.shutdown_flag.clear()
    context.scan_filters = {"max_read_bytes": 8}
    context.scan_budget = None
    conn = FailingConnection()

    content = scanner.read_file_content(
        conn, "DATA", "file.txt", chunk_size=4, file_size=8
    )

    assert content is None
    assert conn.calls == [(0, 4), (4, 4), (4, 4), (4, 4)]


def test_scan_share_records_incomplete_content_read(monkeypatch):
    class Entry:
        filename = "notes.txt"
        isDirectory = False
        file_size = 8
        create_time = None
        last_write_time = None

    class ListingConnection:
        def listPath(self, *args, **kwargs):
            return [Entry()]

    monkeypatch.setattr(scanner, "read_file_content", lambda *args, **kwargs: None)
    monkeypatch.setattr(scanner, "update_partial_snapshot", lambda **kwargs: None)
    context.shutdown_flag.clear()
    context.worker_deadline = None
    context.scan_budget = None
    context.scan_filters = {
        "download_policy": "none",
        "max_size": 1024,
        "max_read_bytes": 1024,
    }
    stats = scanner._empty_file_scan_stats()

    scanner.scan_share(
        ListingConnection(), "DATA", "/", "192.0.2.51", stats, [], []
    )

    assert stats["content_read_failures"] == 1


def test_content_read_continues_after_short_chunk_when_size_is_known():
    class ShortReadConnection:
        calls = []

        def retrieveFileFromOffset(self, share, path, output, offset, length, **kwargs):
            self.calls.append((offset, length))
            data = b"abcdefgh"
            returned_length = min(2, length)
            output.write(data[offset:offset + returned_length])

    context.shutdown_flag.clear()
    context.scan_filters = {"max_read_bytes": 8}
    context.scan_budget = None
    conn = ShortReadConnection()

    content = scanner.read_file_content(
        conn, "DATA", "file.txt", chunk_size=4, file_size=8
    )

    assert content == b"abcdefgh"
    assert conn.calls == [(0, 4), (2, 4), (4, 4), (6, 2)]


def test_parallel_share_scan_assigns_every_subtree_once(monkeypatch):
    class DirectoryEntry:
        def __init__(self, name):
            self.filename = name
            self.isDirectory = True

    class CoordinatorConnection:
        tree = {
            "": ["A", "B"],
            "A": ["A1", "A2"],
            "B": ["B1", "B2"],
            "A/A1": [],
            "A/A2": [],
            "B/B1": [],
            "B/B2": [],
        }

        def listPath(self, share, path, **kwargs):
            return [DirectoryEntry(name) for name in self.tree[path]]

    class FakePool:
        def __init__(self):
            self.get_threads = []
            self.release_threads = []

        def get_connection(self, *args, **kwargs):
            self.get_threads.append(threading.get_ident())
            return object()

        def release_connection(self, *args, **kwargs):
            self.release_threads.append(threading.get_ident())

    calls = []
    calls_lock = threading.Lock()

    def fake_scan_share(
        conn,
        share,
        path,
        ip,
        stats,
        results,
        files,
        *args,
        _max_depth=None,
        _directory_callback=None,
        **kwargs,
    ):
        with calls_lock:
            calls.append((path, _max_depth, threading.get_ident()))
        stats["files_scanned"] += 1
        files.append({"path": path})
        for child in CoordinatorConnection.tree[path.replace("/", "", 1) if path == "/" else path]:
            child_path = child if path == "/" else f"{path}/{child}"
            if _directory_callback is not None:
                _directory_callback(child_path, child_path.count("/") + 1)

    fake_pool = FakePool()
    monkeypatch.setattr(scanner, "connection_pool", fake_pool)
    monkeypatch.setattr(scanner, "scan_share", fake_scan_share)
    monkeypatch.setattr(scanner, "update_partial_snapshot", lambda **kwargs: None)
    context.shutdown_flag.clear()
    context.worker_deadline = None
    stats = scanner._empty_file_scan_stats()
    results = []
    files = []

    scanner.scan_share_parallel(
        CoordinatorConnection(),
        "DATA",
        "192.0.2.50",
        stats,
        results,
        files,
        username="analyst",
        password="secret",
        domain="WORKGROUP",
        is_direct_tcp=True,
        per_host_workers=2,
    )

    expected_paths = {"/", "A", "B", "A/A1", "A/A2", "B/B1", "B/B2"}
    assert {path for path, _depth, _thread in calls} == expected_paths
    assert len(calls) == len(expected_paths)
    assert stats["files_scanned"] == len(expected_paths)
    assert {item["path"] for item in files} == expected_paths
    assert len(fake_pool.get_threads) == 1
    assert sorted(fake_pool.get_threads) == sorted(fake_pool.release_threads)


def test_parallel_and_serial_share_scans_cover_the_same_files(monkeypatch):
    class Entry:
        def __init__(self, name, is_directory):
            self.filename = name
            self.isDirectory = is_directory
            self.file_size = 1
            self.create_time = None
            self.last_write_time = None

    class TreeConnection:
        tree = {
            "": [("root.zzz", False), ("A", True), ("B", True)],
            "A": [("a.zzz", False), ("A1", True)],
            "A/A1": [("a1.zzz", False)],
            "B": [("b.zzz", False), ("B1", True)],
            "B/B1": [("b1.zzz", False)],
        }

        def listPath(self, share, path, **kwargs):
            return [Entry(*item) for item in self.tree[path]]

    class TreePool:
        def get_connection(self, *args, **kwargs):
            return TreeConnection()

        def release_connection(self, *args, **kwargs):
            return None

    context.shutdown_flag.clear()
    context.worker_deadline = None
    context.scan_budget = None
    context.scan_filters = {
        "download_policy": "none",
        "max_size": 1024,
        "max_read_bytes": 0,
    }
    monkeypatch.setattr(scanner, "connection_pool", TreePool())
    monkeypatch.setattr(scanner, "update_partial_snapshot", lambda **kwargs: None)

    serial_stats = scanner._empty_file_scan_stats()
    serial_results = []
    serial_files = []
    scanner.scan_share(
        TreeConnection(),
        "DATA",
        "/",
        "192.0.2.60",
        serial_stats,
        serial_results,
        serial_files,
    )

    parallel_stats = scanner._empty_file_scan_stats()
    parallel_results = []
    parallel_files = []
    scanner.scan_share_parallel(
        TreeConnection(),
        "DATA",
        "192.0.2.60",
        parallel_stats,
        parallel_results,
        parallel_files,
        username="analyst",
        password="secret",
        domain="WORKGROUP",
        is_direct_tcp=True,
        per_host_workers=3,
    )

    assert {item["path"] for item in parallel_files} == {
        item["path"] for item in serial_files
    }
    assert parallel_stats == serial_stats
    assert parallel_results == serial_results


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


@pytest.mark.parametrize("workers, fail_on_permission_check", [(1, False), (4, False), (1, True)])
def test_scan_host_stops_after_directory_protocol_error(monkeypatch, workers, fail_on_permission_check):
    share_name = "Bilgi İşlem Genel"
    listed_paths = []
    released = []
    errors = []

    class MalformedResponseConnection(PermissionConnection):
        def listShares(self, **kwargs):
            return [
                SimpleNamespace(name=name, type=0, comments="")
                for name in (share_name, "Other")
            ]

        def listPath(self, share, path, **kwargs):
            listed_paths.append((share, path))
            if path == "/" and not fail_on_permission_check:
                return []
            if path == "":
                return [
                    SimpleNamespace(filename="notes.zzz", isDirectory=False, file_size=1),
                    SimpleNamespace(filename="A", isDirectory=True),
                    SimpleNamespace(filename="B", isDirectory=True),
                ]
            raise ProtocolError("Not enough data to decode SMB2 header")

    conn = MalformedResponseConnection()
    owner = threading.get_ident()
    monkeypatch.setattr(scanner, "check_port", lambda *args, **kwargs: True)
    monkeypatch.setattr(
        scanner,
        "connection_pool",
        SimpleNamespace(
            get_connection=lambda *args, **kwargs: conn if threading.get_ident() == owner else None,
            release_connection=lambda *args: released.append(threading.get_ident()),
        ),
    )
    monkeypatch.setattr(scanner, "update_partial_snapshot", lambda **kwargs: None)
    monkeypatch.setattr(logger, "log_error", errors.append)
    monkeypatch.setattr(context, "worker_deadline", None)
    monkeypatch.setattr(context, "scan_budget", None)
    monkeypatch.setattr(context, "scan_filters", {"download_policy": "none", "max_read_bytes": 0})
    context.shutdown_flag.clear()

    result = scanner.scan_host("192.0.2.40", per_host_workers=workers)

    expected_paths = ["/"] if fail_on_permission_check else ["/", "", "A"]
    expected_files = [] if fail_on_permission_check else ["notes.zzz"]
    assert listed_paths == [(share_name, path) for path in expected_paths]
    assert released == [owner]
    assert result["partial"] is True
    assert result["stats"]["directory_errors"] == 1
    assert [item["path"] for item in result["files"]] == expected_files
    assert errors == [result["error"]]
    assert share_name in result["error"]
    assert "Not enough data to decode SMB2 header" in result["error"]
