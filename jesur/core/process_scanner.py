"""Hard-timeout host scan worker isolation."""

import multiprocessing
import time
import traceback
from multiprocessing.connection import Connection
from typing import Any, Dict


def _compact_exception_message(exc: BaseException) -> str:
    exc_type = type(exc).__name__
    raw_msg = str(exc).strip()
    if not raw_msg:
        return exc_type
    first_line = raw_msg.splitlines()[0].strip()
    if len(first_line) > 200:
        first_line = first_line[:197] + "..."
    return f"{exc_type}: {first_line}"


def _scan_process_entry(pipe: Connection, ip: str, kwargs: Dict[str, Any]) -> None:
    """Configure isolated runtime state, scan one host, and return one message."""
    try:
        from jesur.core import context
        from jesur.utils.logger import configure_logging

        context.output_dir = kwargs.pop("_output_dir")
        context.scan_filters = kwargs.pop("_scan_filters")
        context.verbose_mode = bool(kwargs.pop("_verbose_mode"))
        context.quiet_mode = bool(kwargs.pop("_quiet_mode"))
        context.scan_id = kwargs.pop("_scan_id", "unassigned")
        context.log_json = bool(kwargs.pop("_log_json", False))
        configure_logging(scan_id=context.scan_id, json_format=context.log_json)

        from jesur.core.analyzer import configure_pattern_file
        from jesur.core.scanner import scan_host

        context.scan_budget = kwargs.pop("_scan_budget", None)
        pattern_file = kwargs.pop("_pattern_file", None)
        if pattern_file:
            configure_pattern_file(pattern_file)
        data = scan_host(ip=ip, **kwargs)
        pipe.send(("ok", data))
    except BaseException as exc:
        try:
            pipe.send(
                (
                    "error",
                    {
                        "message": _compact_exception_message(exc),
                        "traceback": traceback.format_exc(),
                    },
                )
            )
        except (BrokenPipeError, EOFError, OSError):
            pass
    finally:
        pipe.close()


def _stop_process(process: Any) -> None:
    if not process.is_alive():
        process.join(timeout=0.2)
        return
    process.terminate()
    process.join(timeout=1.0)
    if process.is_alive() and hasattr(process, "kill"):
        process.kill()
        process.join(timeout=1.0)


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
    }
    timeout_seconds = float(timeout)
    budget = getattr(context, 'scan_budget', None)
    budget_deadline = getattr(budget, 'deadline', None)
    if budget_deadline is not None:
        remaining = budget_deadline - time.monotonic()
        if remaining <= 0:
            result["error"] = "Global scan duration budget exhausted"
            result["timed_out"] = True
            return result
        timeout_seconds = min(timeout_seconds, remaining)
    timeout_seconds = max(0.001, timeout_seconds)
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
        result["error"] = _compact_exception_message(exc)
        return result
    child_pipe.close()
    deadline = time.monotonic() + timeout_seconds
    message = None
    try:
        while time.monotonic() < deadline:
            if parent_pipe.poll(min(0.1, max(0.0, deadline - time.monotonic()))):
                message = parent_pipe.recv()
                break
            if not process.is_alive():
                break
        if message is None and parent_pipe.poll():
            message = parent_pipe.recv()

        if message is None:
            if process.is_alive():
                result["error"] = f"Scan timeout after {timeout_seconds:.3g} seconds"
                result["timed_out"] = True
            else:
                result["error"] = f"Scan worker exited with code {process.exitcode}"
            return result

        status, payload = message
        if status == "error":
            result["error"] = payload["message"]
            result["traceback"] = payload["traceback"]
            return result

        result.update(
            {
                "success": True,
                "stats": payload.get("stats", {}),
                "results": payload.get("results", []),
                "files": payload.get("files", []),
                "security": payload.get("security", {}),
            }
        )
        return result
    except (EOFError, OSError) as exc:
        result["error"] = _compact_exception_message(exc)
        return result
    finally:
        parent_pipe.close()
        _stop_process(process)
