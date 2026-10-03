"""
System Logs Evidence Collector for macOS Unified Logging System and Installation Logs.
"""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, List

from triage.collectors.base import BaseCollector
from triage.config import run_command
from triage.engine.storage import StorageManager

class LogCollector(BaseCollector):
    """Collects system event logs from macOS Unified Logging System (`log show`) and installation logs."""

    name = "logs"
    description = "Collects system event logs (macOS Unified Logs filtering sudo/errors/failures) and installation logs"

    def collect(self, storage: StorageManager) -> Dict[str, Any]:
        raw_outputs = []
        log_entries: List[Dict[str, Any]] = []

        # 1. macOS Unified Log query via log show
        # Filter for recent 1 hour events involving sudo, error, or fail
        cmd_log = [
            "log", "show",
            "--predicate", 'eventMessage contains[c] "error" or eventMessage contains[c] "fail" or eventMessage contains[c] "sudo" or process contains[c] "sudo"',
            "--last", "1h",
            "--style", "json"
        ]
        
        code_log, out_log, err_log = run_command(cmd_log, timeout=15)
        raw_outputs.append(f"=== log show (Unified Logs - Last 1h) ===\n{out_log[:5000] if code_log == 0 else err_log}\n")

        if code_log == 0 and out_log.strip():
            try:
                parsed_json_logs = json.loads(out_log)
                if isinstance(parsed_json_logs, list):
                    for entry in parsed_json_logs[:100]:  # Limit to 100 most recent for clean triage report
                        log_entries.append({
                            "timestamp": entry.get("timestamp"),
                            "process": entry.get("processImagePath", "").split("/")[-1] or entry.get("processID"),
                            "subsystem": entry.get("subsystem"),
                            "category": entry.get("category"),
                            "message": entry.get("eventMessage")
                        })
            except Exception:
                # If json parsing fails, fallback to line parsing
                for line in out_log.splitlines()[:50]:
                    if line.strip():
                        log_entries.append({"raw_line": line.strip()})

        # 2. Installation Log (/var/log/install.log)
        install_log_path = Path("/var/log/install.log")
        install_entries: List[str] = []
        if install_log_path.exists():
            try:
                lines = install_log_path.read_text(encoding='utf-8', errors='ignore').splitlines()
                install_entries = lines[-30:]  # Last 30 install events
                raw_outputs.append(f"=== /var/log/install.log (Last 30 lines) ===\n" + "\n".join(install_entries) + "\n")
            except Exception as e:
                raw_outputs.append(f"=== /var/log/install.log ===\nError reading file: {str(e)}\n")

        structured_data = {
            "collection_timestamp": datetime.now(timezone.utc).isoformat(),
            "unified_log_events_collected": len(log_entries),
            "recent_installation_log_lines": len(install_entries),
            "unified_logs": log_entries,
            "install_log_snippet": install_entries
        }

        # CSV formatting
        csv_rows = []
        for entry in log_entries:
            csv_rows.append({
                "timestamp": entry.get("timestamp", "N/A"),
                "process": entry.get("process", "N/A"),
                "message": entry.get("message", entry.get("raw_line", "N/A"))
            })

        # Save artifacts
        raw_content = "\n".join(raw_outputs)
        raw_path = storage.save_raw("logs.txt", raw_content)
        json_path = storage.save_json("logs.json", structured_data)
        csv_path = storage.save_csv("logs.csv", csv_rows)

        return {
            "collector": self.name,
            "unified_logs_count": len(log_entries),
            "install_logs_count": len(install_entries),
            "artifacts": [str(raw_path.name), str(json_path.name), str(csv_path.name)]
        }
