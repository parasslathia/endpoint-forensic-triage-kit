"""
Tests for HTML report generator.
"""

import unittest
import tempfile
from pathlib import Path

from triage.engine.storage import StorageManager
from triage.collectors.system_info import SystemInfoCollector
from triage.engine.manifest import ManifestManager
from triage.reporters.html_reporter import HTMLReporter

class TestHTMLReporter(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.storage = StorageManager(base_output_dir=Path(self.temp_dir.name), case_id="test_report_case")

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_html_report_generation(self):
        # Collect & manifest
        SystemInfoCollector().collect(self.storage)
        ManifestManager(self.storage).generate_manifest()

        # Generate report
        reporter = HTMLReporter(self.storage.case_dir)
        report_path = reporter.generate()

        self.assertTrue(report_path.exists())
        content = report_path.read_text(encoding='utf-8')
        self.assertIn("Endpoint Forensic Snapshot & Triage Report", content)
        self.assertIn("INTEGRITY VERIFIED", content)

if __name__ == "__main__":
    unittest.main()
