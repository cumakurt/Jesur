"""Hard-timeout host scan worker isolation."""

import json
import multiprocessing
import os
import signal
import tempfile
import time
import traceback
from multiprocessing.connection import Connection
from typing import Any, Dict, Optional

from jesur.utils.errors import compact_exception_message

# Leave time for the worker to flush partial results after a soft stop.
_SOFT_STOP_GRACE_SECONDS = 5.0


def _load_partial(path: Optional[str]) -> Optional[Dict[str, Any]]:
    if not path or not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
        if isinstance(payload, dict):
            return payload
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError, ValueError):
        return None
    return None


def _cleanup_partial(path: Optional[str]) -> None:
    if not path:
        return
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    except OSError:
        pass


def _empty_scan_payload() -> Dict[str, Any]:
    return {
        "stats": {},
        "results": [],
        "files": [],
        "security": {},
        "error": None,
        "auth_failed": False,
        "partial": False,
        "timed_out": False,
    }


def _scan_process_entry(pipe: Connection, ip: str, kwargs: Dict[str, Any]) -> None:
    """Configure isolated runtime state, scan one host, and return one message."""
    partial_path = kwargs.pop("_partial_results_path", None)
    worker_deadline = kwargs.pop("_worker_deadline", None)
    payload = _empty_scan_payload()

    try:
        from jesur.core import context
        from jesur.utils.logger import configure_logging

        context.output_dir = kwargs.pop("_output_dir")
        context.scan_filters = kwargs.pop("_scan_filters")
        context.verbose_mode = bool(kwargs.pop("_verbose_mode"))
        context.quiet_mode = bool(kwargs.pop("_quiet_mode"))
        context.scan_id = kwargs.pop("_scan_id", "unassigned")
        context.log_json = bool(kwargs.pop("_log_json", False))
        context.worker_deadline = worker_deadline
        context.partial_results_path = partial_path
        configure_logging(scan_id=context.scan_id, json_format=context.log_json)

        def _request_stop(_signum, _frame) -> None:
            context.shutdown_flag.set()

        try:
            signal.signal(signal.SIGTERM, _request_stop)
            signal.signal(signal.SIGINT, _request_stop)
        except (ValueError, OSError):
            pass

        from jesur.core.analyzer import configure_pattern_file
        from jesur.core.scanner import scan_host

        context.scan_budget = kwargs.pop("_scan_budget", None)
        pattern_file = kwargs.pop("_pattern_file", None)
        if pattern_file:
            configure_pattern_file(pattern_file)

        data = scan_host(ip=ip, **kwargs)
        timed_out = worker_deadline is not None and time.monotonic() >= worker_deadline
        payload = {
            "stats": data.get("stats", {}),
            "results": data.get("results", []),
            "files": data.get("files", []),
            "security": data.get("security", {}),
            "error": data.get("error"),
            "auth_failed": bool(data.get("auth_failed")),
            "partial": bool(data.get("partial") or timed_out or context.shutdown_flag.is_set()),
            "timed_out": timed_out,
        }
        context.update_partial_snapshot(
            stats=payload["stats"],
            results=payload["results"],
            files=payload["files"],
            security=payload["security"],
            force=True,
        )
        pipe.send(("ok", payload))
    except BaseException as exc:
        try:
            from jesur.core import context

            context.update_partial_snapshot(force=True)
        except Exception:
            pass
        try:
            pipe.send(
                (
                    "error",
                    {
                        "message": compact_exception_message(exc),
                        "traceback": traceback.format_exc(),
                    },
                )
            )
        except (BrokenPipeError, EOFError, OSError):
            pass
    finally:
        try:
            from jesur.core import context

            context.worker_deadline = None
            context.partial_results_path = None
        except Exception:
            pass
        pipe.close()


def _stop_process(process: Any, *, grace_seconds: float = 0.0) -> None:
    if not process.is_alive():
        process.join(timeout=0.2)
        return
    process.terminate()
    process.join(timeout=max(0.2, grace_seconds))
    if process.is_alive() and hasattr(process, "kill"):
        process.kill()
        process.join(timeout=1.0)


def _apply_payload(result: Dict[str, Any], payload: Dict[str, Any], *, timed_out: bool) -> Dict[str, Any]:
    has_data = bool(payload.get("results") or payload.get("files") or payload.get("stats"))
    auth_failed = bool(payload.get("auth_failed"))
    result.update(
        {
            "success": not auth_failed,
            "stats": payload.get("stats", {}) or {},
            "results": payload.get("results", []) or [],
            "files": payload.get("files", []) or [],
            "security": payload.get("security", {}) or {},
            "error": payload.get("error") or result.get("error"),
            "auth_failed": auth_failed,
            "partial": bool(payload.get("partial") or timed_out),
            "timed_out": timed_out,
        }
    )
    if timed_out:
        result["error"] = (
            "Scan timeout; partial findings were preserved"
            if has_data
            else result.get("error")
        )
    return result


def scan_host_with_timeout(ip: str, timeout: int = 120, **kwargs: Any) -> Dict[str, Any]:
    """Scan one host in a disposable process that can be terminated on timeout."""
    from jesur.core import context

    result: Dict[str, Any] = {
        "success": False,
        "results": [],
        "files": [],
        "stats": {},
        "security": {},
        "error": None,
        "auth_failed": False,
        "partial": False,
        "timed_out": False,
    }
    if context.shutdown_flag.is_set():
        result["error"] = "Scan cancelled"
        result["cancelled"] = True
        return result
    timeout_seconds = float(timeout)
    budget = getattr(context, "scan_budget", None)
    budget_deadline = getattr(budget, "deadline", None)
    if budget_deadline is not None:
        remaining = budget_deadline - time.monotonic()
        if remaining <= 0:
            result["error"] = "Global scan duration budget exhausted"
            result["timed_out"] = True
            return result
        timeout_seconds = min(timeout_seconds, remaining)
    timeout_seconds = max(0.001, timeout_seconds)

    soft_deadline = time.monotonic() + max(
        0.001, timeout_seconds - min(_SOFT_STOP_GRACE_SECONDS, timeout_seconds * 0.25)
    )
    partial_fd, partial_path = tempfile.mkstemp(
        prefix=f".jesur-host-{ip.replace(':', '_')}-",
        suffix=".partial.json",
        dir=context.output_dir if os.path.isdir(context.output_dir) else None,
    )
    os.close(partial_fd)
    os.unlink(partial_path)

    process_kwargs = dict(kwargs)
    process_kwargs.update(
        {
            "_output_dir": context.output_dir,
            "_scan_filters": context.scan_filters,
            "_verbose_mode": context.verbose_mode,
            "_quiet_mode": context.quiet_mode,
            "_scan_budget": context.scan_budget,
            "_pattern_file": context.pattern_file,
            "_scan_id": context.scan_id,
            "_log_json": context.log_json,
            "_worker_deadline": soft_deadline,
            "_partial_results_path": partial_path,
        }
    )
    mp_context = multiprocessing.get_context("spawn")
    parent_pipe, child_pipe = mp_context.Pipe(duplex=False)
    process = mp_context.Process(
        target=_scan_process_entry,
        args=(child_pipe, ip, process_kwargs),
        daemon=True,
    )
    try:
        process.start()
    except Exception as exc:
        parent_pipe.close()
        child_pipe.close()
        _cleanup_partial(partial_path)
        result["error"] = compact_exception_message(exc)
        return result
    child_pipe.close()
    hard_deadline = time.monotonic() + timeout_seconds
    message = None
    timed_out = False
    try:
        while time.monotonic() < hard_deadline:
            if context.shutdown_flag.is_set():
                result["error"] = "Scan cancelled"
                result["cancelled"] = True
                # Ask the worker to stop and try to collect whatever it flushed.
                if process.is_alive():
                    process.terminate()
                    grace_deadline = time.monotonic() + _SOFT_STOP_GRACE_SECONDS
                    while time.monotonic() < grace_deadline:
                        if parent_pipe.poll(0.1):
                            message = parent_pipe.recv()
                            break
                        if not process.is_alive():
                            break
                break
            if parent_pipe.poll(min(0.1, max(0.0, hard_deadline - time.monotonic()))):
                message = parent_pipe.recv()
                break
            if not process.is_alive():
                break
        else:
            timed_out = True

        if message is None and timed_out and process.is_alive():
            # Soft-stop first so the worker can return partial findings on the pipe.
            process.terminate()
            grace_deadline = time.monotonic() + _SOFT_STOP_GRACE_SECONDS
            while time.monotonic() < grace_deadline:
                if parent_pipe.poll(0.1):
                    message = parent_pipe.recv()
                    break
                if not process.is_alive():
                    break

        if message is None and parent_pipe.poll():
            message = parent_pipe.recv()

        if message is None:
            partial = _load_partial(partial_path)
            if partial and (partial.get("results") or partial.get("files") or partial.get("stats")):
                return _apply_payload(result, partial, timed_out=True)
            if timed_out or process.is_alive():
                result["error"] = f"Scan timeout after {timeout_seconds:.3g} seconds"
                result["timed_out"] = True
            else:
                result["error"] = f"Scan worker exited with code {process.exitcode}"
            return result

        status, payload = message
        if status == "error":
            partial = _load_partial(partial_path)
            if partial and (partial.get("results") or partial.get("files")):
                applied = _apply_payload(result, partial, timed_out=timed_out)
                applied["error"] = payload["message"]
                return applied
            result["error"] = payload["message"]
            result["traceback"] = payload["traceback"]
            return result

        return _apply_payload(result, payload, timed_out=timed_out or bool(payload.get("timed_out")))
    except (EOFError, OSError) as exc:
        partial = _load_partial(partial_path)
        if partial and (partial.get("results") or partial.get("files")):
            return _apply_payload(result, partial, timed_out=True)
        result["error"] = compact_exception_message(exc)
        return result
    finally:
        parent_pipe.close()
        _stop_process(process, grace_seconds=0.5 if timed_out else 0.0)
        _cleanup_partial(partial_path)
