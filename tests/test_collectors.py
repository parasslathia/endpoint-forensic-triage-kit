"""
Tests for evidence collectors.
"""

import unittest
import tempfile
from pathlib import Path

from triage.engine.storage import StorageManager
from triage.collectors.system_info import SystemInfoCollector
from triage.collectors.processes import ProcessCollector
from triage.collectors.users import UserCollector
from triage.collectors.network import NetworkCollector
from triage.collectors.logs import LogCollector

class TestCollectors(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.storage = StorageManager(base_output_dir=Path(self.temp_dir.name), case_id="test_case")

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_system_info_collector(self):
        collector = SystemInfoCollector()
        res = collector.collect(self.storage)
        self.assertEqual(res["collector"], "system_info")
        self.assertTrue((self.storage.json_dir / "system_info.json").exists())
        self.assertTrue((self.storage.raw_dir / "system_info.txt").exists())
        self.assertTrue((self.storage.csv_dir / "system_info.csv").exists())

    def test_process_collector(self):
        collector = ProcessCollector()
        res = collector.collect(self.storage)
        self.assertEqual(res["collector"], "processes")
        self.assertGreater(res["total_processes"], 0)
        self.assertTrue((self.storage.json_dir / "processes.json").exists())

    def test_user_collector(self):
        collector = UserCollector()
        res = collector.collect(self.storage)
        self.assertEqual(res["collector"], "users")
        self.assertTrue((self.storage.json_dir / "users.json").exists())

    def test_network_collector(self):
        collector = NetworkCollector()
        res = collector.collect(self.storage)
        self.assertEqual(res["collector"], "network")
        self.assertTrue((self.storage.json_dir / "network.json").exists())

    def test_log_collector(self):
        collector = LogCollector()
        res = collector.collect(self.storage)
        self.assertEqual(res["collector"], "logs")
        self.assertTrue((self.storage.json_dir / "logs.json").exists())

if __name__ == "__main__":
    unittest.main()
