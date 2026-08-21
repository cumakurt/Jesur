"""Centralized console, rotating-file, and JSON logging."""

import json
import logging
import os
import sys
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from typing import Any, Optional

from jesur.core import context

_logger: Optional[logging.Logger] = None
_scan_id = "unassigned"


def _resolve_log_level() -> int:
    if context.quiet_mode:
        return logging.WARNING
    if context.verbose_mode:
        return logging.DEBUG
    return logging.INFO


class _ScanFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.scan_id = _scan_id
        return True


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
            "logger": record.name,
            "level": record.levelname,
            "scan_id": getattr(record, "scan_id", "unassigned"),
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)


class _OwnerOnlyRotatingFileHandler(RotatingFileHandler):
    """Create every active log file with mode 0600, including after rotation."""

    def _open(self):  # type: ignore[no-untyped-def]
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        if hasattr(os, 'O_NOFOLLOW'):
            flags |= os.O_NOFOLLOW
        fd = os.open(self.baseFilename, flags, 0o600)
        os.chmod(self.baseFilename, 0o600)
        return os.fdopen(fd, 'a', encoding=self.encoding, errors=self.errors)


def _text_formatter() -> logging.Formatter:
    return logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - [%(scan_id)s] %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S',
    )


def get_logger() -> logging.Logger:
    global _logger
    if _logger is None:
        _logger = logging.getLogger('jesur')
        _logger.setLevel(logging.DEBUG)
        _logger.propagate = False
        handler = logging.StreamHandler(sys.stdout)
        handler._jesur_console = True  # type: ignore[attr-defined]
        handler.addFilter(_ScanFilter())
        handler.setFormatter(_text_formatter())
        handler.setLevel(_resolve_log_level())
        _logger.addHandler(handler)
    return _logger


def configure_logging(
    *,
    scan_id: str,
    log_file: Optional[str] = None,
    json_format: bool = False,
    max_bytes: int = 5 * 1024 * 1024,
    backup_count: int = 3,
) -> logging.Logger:
    """Configure one console handler and an optional owner-only rotating file."""
    global _scan_id
    _scan_id = scan_id
    logger = get_logger()
    formatter: logging.Formatter = JsonFormatter() if json_format else _text_formatter()
    for handler in list(logger.handlers):
        if isinstance(handler, RotatingFileHandler):
            logger.removeHandler(handler)
            handler.close()
        elif getattr(handler, '_jesur_console', False):
            handler.setFormatter(formatter)
            handler.setLevel(_resolve_log_level())

    if log_file:
        target = os.path.abspath(os.path.expanduser(log_file))
        os.makedirs(os.path.dirname(target), exist_ok=True)
        file_handler = _OwnerOnlyRotatingFileHandler(
            target,
            maxBytes=max(1024, int(max_bytes)),
            backupCount=max(0, int(backup_count)),
            encoding='utf-8',
        )
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(formatter)
        file_handler.addFilter(_ScanFilter())
        logger.addHandler(file_handler)
    return logger


def _refresh_console_level(logger: logging.Logger) -> None:
    for handler in logger.handlers:
        if getattr(handler, '_jesur_console', False):
            handler.setLevel(_resolve_log_level())


def log_error(message: Any, exc_info: Any = None, logger: Optional[logging.Logger] = None) -> None:
    logger = logger or get_logger()
    _refresh_console_level(logger)
    logger.error(message, exc_info=exc_info)


def log_warning(message: Any, logger: Optional[logging.Logger] = None) -> None:
    logger = logger or get_logger()
    _refresh_console_level(logger)
    logger.warning(message)


def log_info(message: Any, logger: Optional[logging.Logger] = None) -> None:
    logger = logger or get_logger()
    _refresh_console_level(logger)
    logger.info(message)


def log_debug(message: Any, logger: Optional[logging.Logger] = None) -> None:
    logger = logger or get_logger()
    _refresh_console_level(logger)
    logger.debug(message)
