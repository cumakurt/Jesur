"""Process-safe scan resource budgets."""

import time
from contextlib import nullcontext
from typing import Any, Dict, Optional


class ScanBudget:
    """Coordinate byte and duration limits across host worker processes."""

    def __init__(
        self,
        *,
        max_read_bytes: int = 0,
        max_download_bytes: int = 0,
        deadline: Optional[float] = None,
        state: Optional[Any] = None,
        lock: Optional[Any] = None,
    ) -> None:
        self.limits = {
            "bytes_read": max(0, int(max_read_bytes)),
            "bytes_downloaded": max(0, int(max_download_bytes)),
        }
        self.deadline = deadline
        self.state = state if state is not None else {
            "bytes_read": 0,
            "bytes_downloaded": 0,
        }
        self.lock = lock

    def _locked(self):
        return self.lock if self.lock is not None else nullcontext()

    def time_exhausted(self) -> bool:
        return self.deadline is not None and time.monotonic() >= self.deadline

    def remaining(self, metric: str) -> Optional[int]:
        limit = self.limits.get(metric, 0)
        if limit <= 0:
            return None
        with self._locked():
            return max(0, limit - int(self.state.get(metric, 0)))

    def reserve_up_to(self, metric: str, requested: int) -> int:
        """Atomically reserve up to requested bytes and return the reservation."""
        requested = max(0, int(requested))
        if requested == 0 or self.time_exhausted():
            return 0
        limit = self.limits.get(metric, 0)
        if limit <= 0:
            return requested
        with self._locked():
            used = int(self.state.get(metric, 0))
            reserved = min(requested, max(0, limit - used))
            self.state[metric] = used + reserved
            return reserved

    def reserve_exact(self, metric: str, amount: int) -> bool:
        amount = max(0, int(amount))
        if self.time_exhausted():
            return False
        limit = self.limits.get(metric, 0)
        if limit <= 0:
            return True
        with self._locked():
            used = int(self.state.get(metric, 0))
            if amount > max(0, limit - used):
                return False
            self.state[metric] = used + amount
            return True

    def release(self, metric: str, amount: int) -> None:
        amount = max(0, int(amount))
        if amount == 0 or self.limits.get(metric, 0) <= 0:
            return
        with self._locked():
            used = int(self.state.get(metric, 0))
            self.state[metric] = max(0, used - amount)

    def snapshot(self) -> Dict[str, int]:
        with self._locked():
            return {
                "bytes_read": int(self.state.get("bytes_read", 0)),
                "bytes_downloaded": int(self.state.get("bytes_downloaded", 0)),
            }
