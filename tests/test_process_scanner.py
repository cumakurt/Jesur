import json
import multiprocessing
import time
from types import SimpleNamespace

from jesur.core import context
from jesur.core.budget import ScanBudget
from jesur.core import process_scanner
from jesur.core.process_scanner import (
    _apply_payload,
    _load_partial,
    _stop_process,
    scan_host_with_timeout,
)


def test_worker_stop_terminates_a_blocked_process():
    process = multiprocessing.get_context("spawn").Process(
        target=time.sleep,
        args=(30,),
    )
    process.start()

    _stop_process(process)

    assert process.is_alive() is False


def test_expired_global_deadline_does_not_start_a_worker():
    context.scan_budget = ScanBudget(deadline=time.monotonic() - 1)
    try:
        result = scan_host_with_timeout("192.0.2.1", timeout=30)
    finally:
        context.scan_budget = None

    assert result["success"] is False
    assert result["timed_out"] is True
    assert result["error"] == "Global scan duration budget exhausted"


def test_cancelled_scan_does_not_start_a_worker():
    context.shutdown_flag.set()
    try:
        result = scan_host_with_timeout("192.0.2.1", timeout=30)
    finally:
        context.shutdown_flag.clear()

    assert result["success"] is False
    assert result["cancelled"] is True
    assert result["error"] == "Scan cancelled"


def test_cancellation_stops_an_inflight_worker(monkeypatch):
    class FakePipe:
        def poll(self, *args):
            return False

        def close(self):
            pass

    class FakeProcess:
        exitcode = None

        def __init__(self):
            self.alive = True
            self.terminated = False

        def start(self):
            context.shutdown_flag.set()

        def is_alive(self):
            return self.alive

        def terminate(self):
            self.terminated = True
            self.alive = False

        def join(self, timeout=None):
            pass

    process = FakeProcess()
    fake_mp_context = SimpleNamespace(
        Pipe=lambda duplex=False: (FakePipe(), FakePipe()),
        Process=lambda **kwargs: process,
    )
    monkeypatch.setattr(
        process_scanner.multiprocessing,
        "get_context",
        lambda method: fake_mp_context,
    )
    try:
        result = scan_host_with_timeout("192.0.2.1", timeout=30)
    finally:
        context.shutdown_flag.clear()

    assert result["cancelled"] is True
    assert process.terminated is True


def test_partial_snapshot_is_loaded_and_applied(tmp_path):
    partial_path = tmp_path / "host.partial.json"
    partial_path.write_text(
        json.dumps(
            {
                "stats": {"hosts_with_smb": 1, "files_scanned": 4},
                "results": [{"category": "email_address", "path": "a.txt"}],
                "files": [{"path": "a.txt"}],
                "security": {"protocol": "SMB2+"},
                "partial": True,
            }
        ),
        encoding="utf-8",
    )

    payload = _load_partial(str(partial_path))
    assert payload is not None
    result = _apply_payload(
        {
            "success": False,
            "results": [],
            "files": [],
            "stats": {},
            "security": {},
            "error": None,
            "partial": False,
            "timed_out": False,
        },
        payload,
        timed_out=True,
    )

    assert result["success"] is True
    assert result["timed_out"] is True
    assert result["partial"] is True
    assert result["results"][0]["path"] == "a.txt"
    assert result["stats"]["files_scanned"] == 4
    assert "partial findings were preserved" in result["error"]


def test_authentication_failure_payload_is_not_marked_successful():
    result = _apply_payload(
        {
            "success": False,
            "results": [],
            "files": [],
            "stats": {},
            "security": {},
            "error": None,
            "auth_failed": False,
            "partial": False,
            "timed_out": False,
        },
        {
            "stats": {"hosts_with_smb": 0},
            "results": [],
            "files": [],
            "security": {},
            "error": "Failed to authenticate as analyst@WORKGROUP",
            "auth_failed": True,
            "partial": False,
        },
        timed_out=False,
    )

    assert result["success"] is False
    assert result["auth_failed"] is True
    assert result["error"] == "Failed to authenticate as analyst@WORKGROUP"


def test_partial_operation_error_is_preserved_in_parent(monkeypatch):
    parent_pipe, child_pipe = multiprocessing.Pipe(duplex=False)
    payload = {
        "stats": {"directory_errors": 1},
        "files": [{"path": "notes.txt"}],
        "error": "Scan stopped after SMB protocol error",
        "partial": True,
        "timed_out": False,
    }
    process = SimpleNamespace(
        start=lambda: child_pipe.send(("ok", payload)),
        is_alive=lambda: False,
        join=lambda **kwargs: None,
    )
    mp_context = SimpleNamespace(
        Pipe=lambda **kwargs: (parent_pipe, child_pipe),
        Process=lambda **kwargs: process,
    )
    monkeypatch.setattr(process_scanner.multiprocessing, "get_context", lambda method: mp_context)
    monkeypatch.setattr(context, "scan_budget", None)

    result = scan_host_with_timeout("192.0.2.1", timeout=30)

    assert result["success"] is True
    assert result["partial"] is True
    assert result["timed_out"] is False
    assert result["error"] == payload["error"]
    assert result["files"] == payload["files"]
