import json
import logging
import stat

from jesur.utils.logger import configure_logging


def test_json_log_contains_scan_id_and_is_owner_only(tmp_path):
    path = tmp_path / "jesur.log"
    logger = configure_logging(scan_id="scan-abc", log_file=str(path), json_format=True)

    logger.info("scan event")
    for handler in logger.handlers:
        handler.flush()

    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert records[-1]["scan_id"] == "scan-abc"
    assert records[-1]["message"] == "scan event"
    assert records[-1]["level"] == "INFO"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600

    configure_logging(scan_id="unassigned")
