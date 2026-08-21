import hashlib
import json
import stat

from jesur.utils.evidence import write_evidence_manifest


def test_manifest_maps_remote_evidence_to_sha256(tmp_path):
    evidence_dir = tmp_path / "out_download" / "192.0.2.1"
    evidence_dir.mkdir(parents=True)
    evidence = evidence_dir / "DATA__secret.txt__123"
    evidence.write_bytes(b"evidence")
    manifest_path = tmp_path / "reports" / "manifest.json"
    manifest_path.parent.mkdir()
    results = [
        {
            "ip": "192.0.2.1",
            "share": "DATA",
            "path": "docs\\secret.txt",
            "downloaded_file": "192.0.2.1/DATA__secret.txt__123",
        }
    ]

    write_evidence_manifest(results, str(tmp_path), str(manifest_path), "scan-123")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["schema_version"] == 1
    assert manifest["scan_id"] == "scan-123"
    assert manifest["evidence"] == [
        {
            "ip": "192.0.2.1",
            "share": "DATA",
            "remote_path": "docs\\secret.txt",
            "local_path": "out_download/192.0.2.1/DATA__secret.txt__123",
            "size": 8,
            "sha256": hashlib.sha256(b"evidence").hexdigest(),
        }
    ]
    assert stat.S_IMODE(manifest_path.stat().st_mode) == 0o600


def test_manifest_keeps_relative_paths_when_output_root_is_a_symlink(tmp_path):
    real_output = tmp_path / "real-output"
    evidence_dir = real_output / "out_download" / "host"
    evidence_dir.mkdir(parents=True)
    (evidence_dir / "evidence.bin").write_bytes(b"x")
    output_link = tmp_path / "output-link"
    output_link.symlink_to(real_output, target_is_directory=True)
    reports = real_output / "reports"
    reports.mkdir()
    manifest_path = reports / "manifest.json"

    write_evidence_manifest(
        [{"downloaded_file": "host/evidence.bin"}],
        str(output_link),
        str(manifest_path),
        "scan-symlink",
    )

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["evidence"][0]["local_path"] == "out_download/host/evidence.bin"
