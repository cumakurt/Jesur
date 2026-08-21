import time

from jesur.core.budget import ScanBudget


def test_byte_budget_reservations_are_bounded_and_releasable():
    budget = ScanBudget(max_read_bytes=10)

    assert budget.reserve_up_to("bytes_read", 7) == 7
    assert budget.reserve_up_to("bytes_read", 7) == 3
    assert budget.remaining("bytes_read") == 0

    budget.release("bytes_read", 4)

    assert budget.remaining("bytes_read") == 4
    assert budget.snapshot()["bytes_read"] == 6


def test_exact_reservation_does_not_consume_partial_budget():
    budget = ScanBudget(max_download_bytes=5)

    assert budget.reserve_exact("bytes_downloaded", 7) is False
    assert budget.snapshot()["bytes_downloaded"] == 0


def test_expired_duration_budget_rejects_work():
    budget = ScanBudget(max_read_bytes=10, deadline=time.monotonic() - 1)

    assert budget.time_exhausted() is True
    assert budget.reserve_up_to("bytes_read", 1) == 0
