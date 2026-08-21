import multiprocessing
import time

from jesur.core import context
from jesur.core.budget import ScanBudget
from jesur.core.process_scanner import _stop_process, scan_host_with_timeout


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
