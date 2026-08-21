import os
import threading
import time
from queue import Empty, Queue
from threading import Lock
from typing import Any, Dict, List, Optional

class ScanStatus:
    """Tracks scanning progress and status."""
    
    def __init__(self):
        self.current_ip = ""
        self.current_share = ""
        self.current_path = ""
        self.current_action = ""
        self.last_update = time.time()
        self.last_display_update = 0
        self.start_time = None
        self.lock = Lock()

    def update(self, ip=None, share=None, action=None, path=None):
        with self.lock:
            if ip is not None:
                self.current_ip = ip
            if share is not None:
                self.current_share = share
            if path is not None:
                self.current_path = path
            if action is not None:
                self.current_action = action
            self.last_update = time.time()

    def get_status(self):
        with self.lock:
            return {
                'ip': self.current_ip,
                'share': self.current_share,
                'path': self.current_path,
                'action': self.current_action,
                'last_update': self.last_update
            }

    def reset(self):
        """Reset progress fields for a new scan run."""
        with self.lock:
            self.current_ip = ""
            self.current_share = ""
            self.current_path = ""
            self.current_action = ""
            self.last_update = time.time()
            self.last_display_update = 0
            self.start_time = None

class ScanStats:
    """Tracks detailed scan statistics."""
    
    def __init__(self):
        self.lock = Lock()
        self.hosts_scanned = 0
        self.hosts_with_smb = 0
        self.shares_found = 0
        self.readable_shares = 0
        self.writable_shares = 0
        self.files_scanned = 0
        self.sensitive_files_found = 0
        self.sensitive_content_found = 0
        self.bytes_read = 0
        self.files_downloaded = 0
        self.content_read_failures = 0
        self.directory_errors = 0
        self.start_time = None
        self.end_time = None
        
    def increment(self, **kwargs):
        """Increment one or more statistics."""
        with self.lock:
            for key, value in kwargs.items():
                if hasattr(self, key):
                    setattr(self, key, getattr(self, key) + value)
    
    def get_stats(self):
        """Get all statistics as a dictionary."""
        with self.lock:
            return {
                'hosts_scanned': self.hosts_scanned,
                'hosts_with_smb': self.hosts_with_smb,
                'shares_found': self.shares_found,
                'readable_shares': self.readable_shares,
                'writable_shares': self.writable_shares,
                'files_scanned': self.files_scanned,
                'sensitive_files_found': self.sensitive_files_found,
                'sensitive_content_found': self.sensitive_content_found,
                'bytes_read': self.bytes_read,
                'files_downloaded': self.files_downloaded,
                'content_read_failures': self.content_read_failures,
                'directory_errors': self.directory_errors,
                'start_time': self.start_time,
                'end_time': self.end_time
            }
    
    def get_duration(self):
        """Get scan duration in seconds."""
        if self.start_time is not None:
            end = self.end_time or time.time()
            return end - self.start_time
        return 0

    def reset(self):
        """Reset all counters for a new scan run."""
        with self.lock:
            self.hosts_scanned = 0
            self.hosts_with_smb = 0
            self.shares_found = 0
            self.readable_shares = 0
            self.writable_shares = 0
            self.files_scanned = 0
            self.sensitive_files_found = 0
            self.sensitive_content_found = 0
            self.bytes_read = 0
            self.files_downloaded = 0
            self.content_read_failures = 0
            self.directory_errors = 0
            self.start_time = None
            self.end_time = None

# Global Status Objects
scan_status = ScanStatus()
scan_stats = ScanStats()
shutdown_flag = threading.Event()

# Thread-safe collections for results
results_queue: Queue = Queue()
all_files_queue: Queue = Queue()

# Backward compatibility: Keep lists but use locks for thread safety
results: List[Dict[str, Any]] = []
all_files: List[Dict[str, Any]] = []
results_lock = Lock()
all_files_lock = Lock()

# Global configuration
verbose_mode = False
quiet_mode = False
# Base directory for out_download/ and reports/ (set by CLI before scan)
output_dir = os.path.abspath('.')
scan_filters: Dict[str, Any] = {}
scan_budget: Any = None
pattern_file: Any = None
scan_id = "unassigned"
log_json = False
# Soft deadline (monotonic seconds) for isolated host workers.
worker_deadline: Any = None
# JSON snapshot path used to recover findings if a worker is hard-killed.
partial_results_path: Any = None
_partial_snapshot: Dict[str, Any] = {}
_partial_last_flush = 0.0


def worker_should_stop() -> bool:
    """True when Ctrl+C or the host soft-deadline asks the worker to finish."""
    if shutdown_flag.is_set():
        return True
    deadline = worker_deadline
    return deadline is not None and time.monotonic() >= float(deadline)


def update_partial_snapshot(
    *,
    stats: Optional[Dict[str, Any]] = None,
    results: Optional[List[Dict[str, Any]]] = None,
    files: Optional[List[Dict[str, Any]]] = None,
    security: Optional[Dict[str, Any]] = None,
    force: bool = False,
) -> None:
    """Refresh and periodically persist the in-worker findings snapshot."""
    global _partial_last_flush
    if stats is not None:
        _partial_snapshot["stats"] = stats
    if results is not None:
        _partial_snapshot["results"] = results
    if files is not None:
        _partial_snapshot["files"] = files
    if security is not None:
        _partial_snapshot["security"] = security
    path = partial_results_path
    if not path:
        return
    now = time.monotonic()
    if not force and (now - _partial_last_flush) < 2.0:
        return
    try:
        import json
        import tempfile

        payload = {
            "stats": _partial_snapshot.get("stats") or {},
            "results": list(_partial_snapshot.get("results") or []),
            "files": list(_partial_snapshot.get("files") or []),
            "security": _partial_snapshot.get("security") or {},
            "partial": True,
        }
        directory = os.path.dirname(path) or "."
        fd, temp_path = tempfile.mkstemp(prefix=".jesur-partial-", dir=directory)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, default=str)
            os.replace(temp_path, path)
            _partial_last_flush = now
        finally:
            try:
                os.unlink(temp_path)
            except FileNotFoundError:
                pass
    except OSError:
        pass


def reset_runtime_state() -> None:
    """Clear per-run global state before starting a new scan."""
    global scan_budget, pattern_file, scan_id, log_json
    global worker_deadline, partial_results_path, _partial_snapshot, _partial_last_flush
    shutdown_flag.clear()
    scan_status.reset()
    scan_stats.reset()
    scan_budget = None
    pattern_file = None
    scan_id = "unassigned"
    log_json = False
    worker_deadline = None
    partial_results_path = None
    _partial_snapshot = {}
    _partial_last_flush = 0.0
    with results_lock:
        results.clear()
    with all_files_lock:
        all_files.clear()
    for queue in (results_queue, all_files_queue):
        while True:
            try:
                queue.get_nowait()
            except Empty:
                break
