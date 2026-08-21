"""Evidence integrity manifest generation."""

import hashlib
import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List

from jesur.utils.files import atomic_text_writer, resolve_path_within


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_evidence_manifest(
    results: Iterable[Dict[str, Any]],
    output_dir: str,
    manifest_path: str,
    scan_id: str,
) -> str:
    """Record local hashes and original SMB locations for downloaded evidence."""
    entries: List[Dict[str, Any]] = []
    seen = set()
    output_root = os.path.realpath(os.path.abspath(output_dir))
    download_root = os.path.join(output_root, "out_download")
    for result in results:
        relative_path = result.get("downloaded_file")
        if not relative_path:
            continue
        local_path = resolve_path_within(download_root, str(relative_path))
        if local_path is None or local_path in seen:
            continue
        seen.add(local_path)
        if not os.path.isfile(local_path) or os.path.islink(local_path):
            continue
        entries.append(
            {
                "ip": result.get("ip", ""),
                "share": result.get("share", ""),
                "remote_path": result.get("path", ""),
                "local_path": os.path.relpath(local_path, output_root).replace(os.sep, "/"),
                "size": os.path.getsize(local_path),
                "sha256": sha256_file(local_path),
            }
        )
    manifest = {
        "schema_version": 1,
        "scan_id": scan_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "evidence": entries,
    }
    with atomic_text_writer(manifest_path) as output:
        json.dump(manifest, output, indent=2, ensure_ascii=False)
    return manifest_path
