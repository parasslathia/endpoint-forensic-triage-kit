"""
Evidence manifest builder for chain of custody tracking.
"""

import json
import platform
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any

from triage import __version__
from triage.engine.storage import StorageManager
from triage.engine.hasher import calculate_sha256, calculate_sha256_bytes

class ManifestManager:
    """Generates and writes cryptographic evidence manifest files."""

    def __init__(self, storage_manager: StorageManager):
        self.storage = storage_manager

    def generate_manifest(self) -> Path:
        """
        Calculates SHA-256 hashes for all evidence files in the case folder
        and writes a structured manifest.json.
        """
        evidence_files = self.storage.get_all_evidence_files()
        file_entries = []
        combined_hashes = []

        for file_path in evidence_files:
            rel_path = str(file_path.relative_to(self.storage.case_dir))
            sha256_hash = calculate_sha256(file_path)
            stat = file_path.stat()

            combined_hashes.append(sha256_hash)
            file_entries.append({
                "relative_path": rel_path,
                "filename": file_path.name,
                "category": file_path.parent.name,  # raw, json, csv
                "size_bytes": stat.st_size,
                "sha256": sha256_hash,
                "modified_iso": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat()
            })

        # Calculate a cumulative master digest across all evidence hashes
        master_string = "".join(sorted(combined_hashes))
        master_digest = calculate_sha256_bytes(master_string.encode('utf-8'))

        manifest_data: Dict[str, Any] = {
            "case_info": {
                "case_id": self.storage.case_id,
                "acquisition_timestamp": datetime.now(timezone.utc).isoformat(),
                "hostname": socket.gethostname(),
                "platform": platform.platform(),
                "os_release": platform.mac_ver()[0] or platform.release(),
                "triage_tool_version": __version__
            },
            "evidence_summary": {
                "total_files": len(file_entries),
                "master_sha256": master_digest
            },
            "files": file_entries
        }

        manifest_path = self.storage.case_dir / "manifest.json"
        with open(manifest_path, 'w', encoding='utf-8') as f:
            json.dump(manifest_data, f, indent=2)

        return manifest_path
