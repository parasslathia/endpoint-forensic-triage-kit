"""
Tests for evidence hashing, manifest generation, and tamper detection verifier.
"""

import unittest
import tempfile

from pathlib import Path

from triage.engine.storage import StorageManager
from triage.engine.hasher import calculate_sha256
from triage.engine.manifest import ManifestManager
from triage.engine.verifier import EvidenceVerifier
from triage.collectors.system_info import SystemInfoCollector

class TestHasherAndVerifier(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.storage = StorageManager(base_output_dir=Path(self.temp_dir.name), case_id="test_verif_case")

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_hash_and_manifest_verification(self):
        # 1. Collect system info
        collector = SystemInfoCollector()
        collector.collect(self.storage)

        # 2. Build manifest
        manifest_mgr = ManifestManager(self.storage)
        manifest_path = manifest_mgr.generate_manifest()
        self.assertTrue(manifest_path.exists())

        # 3. Verify pristine case
        res_pristine = EvidenceVerifier.verify_case(self.storage.case_dir)
        self.assertTrue(res_pristine["verified_ok"])
        self.assertEqual(res_pristine["failed_files"], 0)
        self.assertEqual(res_pristine["missing_files"], 0)

        # 4. Simulate tampering (modify system_info.json)
        target_file = self.storage.json_dir / "system_info.json"
        target_file.write_text('{"tampered": true}', encoding='utf-8')

        # 5. Verify tampered case
        res_tampered = EvidenceVerifier.verify_case(self.storage.case_dir)
        self.assertFalse(res_tampered["verified_ok"])
        self.assertGreater(res_tampered["failed_files"], 0)

        # Check detail list for MISMATCH entry
        mismatches = [d for d in res_tampered["details"] if d["status"] == "MISMATCH"]
        self.assertGreater(len(mismatches), 0)
        self.assertIn("system_info.json", mismatches[0]["relative_path"])

if __name__ == "__main__":
    unittest.main()
