"""Tests for HTML report generation."""
import os
import stat
import struct
import tempfile
from pathlib import Path
from types import SimpleNamespace

from jesur.reporting import generator
from jesur.reporting.generator import save_results


def test_packaged_logo_is_not_a_placeholder():
    logo_path = Path(generator.__file__).parents[1] / "data" / "jesur_logo.png"
    png = logo_path.read_bytes()
    assert png.startswith(b"\x89PNG\r\n\x1a\n")
    assert struct.unpack(">II", png[16:24]) == (640, 640)


def test_save_results_writes_single_unified_report():
    scan_args = SimpleNamespace(network="192.168.1.0/24", username="u", domain="d")
    with tempfile.TemporaryDirectory() as tmp:
        reports = os.path.join(tmp, "reports")
        path, second = save_results(
            [{"ip": "192.168.1.1", "share": "S", "path": "x.txt", "size": 1,
              "create_time": "c", "last_write_time": "w", "severity": "High"}],
            [{"ip": "192.168.1.1", "share": "S", "path": "backup.zip", "archive_member": "y.txt", "category": "test",
              "match": "m", "file_type": "t", "severity": "Critical", "downloaded_file": None}],
            "t",
            scan_args,
            stats={
                "hosts_scanned": 1,
                "bytes_read": 100,
                "start_time": 0,
                "end_time": 1,
                "scan_id": "scan-test",
                "smb_security": [
                    {
                        "ip": "192.168.1.1",
                        "protocol": "SMB2+",
                        "transport": "direct_tcp",
                        "ntlm_version": "NTLMv2",
                        "signing_supported": True,
                        "signing_required": False,
                        "risk": "medium",
                    }
                ],
            },
            reports_dir=reports,
            download_href_prefix="../out_download/",
        )
        assert path and os.path.isfile(path)
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
        assert second is None
        assert os.path.dirname(path) == reports
        assert "_report_" in os.path.basename(path)
        with open(path, encoding="utf-8") as f:
            html = f.read()
        assert "JESUR" in html or "Jesur" in html
        assert "Accessed files" in html
        assert "Sensitive content" in html
        assert "chartCategories" in html
        assert "filter-category-sensitive" in html
        assert "back-to-top" in html
        assert "pagination-sensitive" in html
        assert 'class="brand-logo"' in html
        assert "jesur_logo.png" in html
        assert "Developer:" in html
        assert "Cuma KURT" in html
        assert "https://github.com/cumakurt/Jesur" in html
        assert "JESUR version" in html
        assert "Critical" in html
        assert "High" in html
        assert "backup.zip!y.txt" in html
        assert "scan-test" in html
        assert "NTLMv2" in html
        logo_path = os.path.join(reports, "jesur_logo.png")
        assert os.path.isfile(logo_path)


def test_save_results_does_not_mutate_input_paths():
    scan_args = SimpleNamespace(network="<net>", username="u", domain="d")
    files = [{"ip": "1.1.1.1", "share": "S", "path": "a/b.txt", "size": 1}]
    results = [{"ip": "1.1.1.1", "share": "S", "path": "c/d.txt", "category": "x", "match": "<secret>"}]
    with tempfile.TemporaryDirectory() as tmp:
        save_results(files, results, "t", scan_args, reports_dir=tmp)

    assert files[0]["path"] == "a/b.txt"
    assert results[0]["path"] == "c/d.txt"
