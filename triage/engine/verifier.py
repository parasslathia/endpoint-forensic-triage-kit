"""
Evidence integrity verifier for forensic validation and tamper detection.
"""

import json
from pathlib import Path
from typing import Dict, Any, List

from triage.engine.hasher import calculate_sha256, calculate_sha256_bytes

class EvidenceVerifier:
    """Verifies evidence directory files against expected SHA-256 manifest records."""

    @staticmethod
    def verify_case(case_dir: Path) -> Dict[str, Any]:
        """
        Loads manifest.json from case_dir, verifies SHA-256 hashes of all files,
        and checks for tampering, missing, or added files.
        """
        case_dir = Path(case_dir)
        manifest_path = case_dir / "manifest.json"

        if not manifest_path.exists():
            return {
                "verified_ok": False,
                "error": f"Manifest file not found at {manifest_path}",
                "total_files": 0,
                "passed_files": 0,
                "failed_files": 0,
                "missing_files": 0,
                "untracked_files": 0,
                "details": []
            }

        try:
            with open(manifest_path, 'r', encoding='utf-8') as f:
                manifest_data = json.load(f)
        except Exception as e:
            return {
                "verified_ok": False,
                "error": f"Failed to parse manifest.json: {str(e)}",
                "details": []
            }

        expected_files = manifest_data.get("files", [])
        expected_master = manifest_data.get("evidence_summary", {}).get("master_sha256")

        details: List[Dict[str, Any]] = []
        passed_count = 0
        failed_count = 0
        missing_count = 0
        current_hashes = []

        manifest_rel_paths = set()

        # Check expected manifest files
        for entry in expected_files:
            rel_path = entry["relative_path"]
            manifest_rel_paths.add(rel_path)
            expected_hash = entry["sha256"]
            target_path = case_dir / rel_path

            if not target_path.exists():
                missing_count += 1
                details.append({
                    "relative_path": rel_path,
                    "status": "MISSING",
                    "expected_sha256": expected_hash,
                    "actual_sha256": None,
                    "message": "File recorded in manifest is missing from disk."
                })
            else:
                actual_hash = calculate_sha256(target_path)
                current_hashes.append(actual_hash)

                if actual_hash == expected_hash:
                    passed_count += 1
                    details.append({
                        "relative_path": rel_path,
                        "status": "MATCH",
                        "expected_sha256": expected_hash,
                        "actual_sha256": actual_hash,
                        "message": "Integrity verified. Hash matches."
                    })
                else:
                    failed_count += 1
                    details.append({
                        "relative_path": rel_path,
                        "status": "MISMATCH",
                        "expected_sha256": expected_hash,
                        "actual_sha256": actual_hash,
                        "message": "TAMPER WARNING: File hash does not match manifest!"
                    })

        # Check for untracked files in raw/, json/, csv/
        untracked_count = 0
        for subfolder in ["raw", "json", "csv"]:
            target_dir = case_dir / subfolder
            if target_dir.exists():
                for file_path in target_dir.glob("**/*"):
                    if file_path.is_file():
                        rel_path = str(file_path.relative_to(case_dir))
                        if rel_path not in manifest_rel_paths:
                            untracked_count += 1
                            details.append({
                                "relative_path": rel_path,
                                "status": "UNTRACKED",
                                "expected_sha256": None,
                                "actual_sha256": calculate_sha256(file_path),
                                "message": "Untracked file found in evidence directory."
                            })

        # Verify master hash
        master_string = "".join(sorted(current_hashes))
        recalculated_master = calculate_sha256_bytes(master_string.encode('utf-8'))
        master_match = (recalculated_master == expected_master) if expected_master else True

        is_overall_ok = (failed_count == 0) and (missing_count == 0) and master_match

        return {
            "verified_ok": is_overall_ok,
            "case_id": manifest_data.get("case_info", {}).get("case_id", case_dir.name),
            "acquisition_timestamp": manifest_data.get("case_info", {}).get("acquisition_timestamp"),
            "total_files": len(expected_files),
            "passed_files": passed_count,
            "failed_files": failed_count,
            "missing_files": missing_count,
            "untracked_files": untracked_count,
            "master_hash_match": master_match,
            "expected_master_sha256": expected_master,
            "actual_master_sha256": recalculated_master,
            "details": details
        }
