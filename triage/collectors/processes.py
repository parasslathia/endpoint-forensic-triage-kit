"""
Process Evidence Collector for macOS.
"""

from datetime import datetime, timezone
from typing import Dict, Any, List

from triage.collectors.base import BaseCollector
from triage.config import run_command
from triage.engine.storage import StorageManager

class ProcessCollector(BaseCollector):
    """Collects running processes, process hierarchy, resource usage, and flags triage indicators."""

    name = "processes"
    description = "Collects running processes, PID/PPID hierarchy, resource usage, and suspicious flags"

    def collect(self, storage: StorageManager) -> Dict[str, Any]:
        # Execute ps command with full arguments
        # ps auxwww provides full command line strings
        code, out_ps, err_ps = run_command(["ps", "auxwww"])
        
        raw_content = f"=== ps auxwww ===\n{out_ps if code == 0 else err_ps}\n"

        processes: List[Dict[str, Any]] = []
        suspicious_flags: List[Dict[str, Any]] = []
        
        user_counts: Dict[str, int] = {}
        total_procs = 0

        if code == 0:
            lines = out_ps.strip().splitlines()
            if lines:
                # Header: USER PID %CPU %MEM VSZ RSS TT STAT STARTED TIME COMMAND
                for line in lines[1:]:
                    parts = line.split(maxsplit=10)
                    if len(parts) >= 11:
                        user = parts[0]
                        pid = parts[1]
                        cpu = parts[2]
                        mem = parts[3]
                        vsz = parts[4]
                        rss = parts[5]
                        tt = parts[6]
                        stat = parts[7]
                        started = parts[8]
                        time = parts[9]
                        cmd = parts[10]

                        total_procs += 1
                        user_counts[user] = user_counts.get(user, 0) + 1

                        try:
                            cpu_val = float(cpu)
                        except ValueError:
                            cpu_val = 0.0

                        try:
                            mem_val = float(mem)
                        except ValueError:
                            mem_val = 0.0

                        proc_entry = {
                            "user": user,
                            "pid": int(pid) if pid.isdigit() else pid,
                            "cpu_pct": cpu_val,
                            "mem_pct": mem_val,
                            "vsz_kb": vsz,
                            "rss_kb": rss,
                            "tty": tt,
                            "stat": stat,
                            "started": started,
                            "cpu_time": time,
                            "command": cmd
                        }

                        processes.append(proc_entry)

                        # Triage flag heuristics (academic forensic rule set)
                        lower_cmd = cmd.lower()
                        if any(tmp_path in lower_cmd for tmp_path in ["/tmp/", "/var/tmp/", "/private/tmp/", "/dev/shm/"]):
                            suspicious_flags.append({
                                "pid": pid,
                                "user": user,
                                "rule": "TMP_PATH_EXECUTION",
                                "description": "Process binary or command line executes from temporary directory",
                                "command": cmd
                            })
                        
                        if cpu_val > 50.0:
                            suspicious_flags.append({
                                "pid": pid,
                                "user": user,
                                "rule": "HIGH_CPU_CONSUMPTION",
                                "description": f"Process consuming unusually high CPU ({cpu_val}%)",
                                "command": cmd
                            })

        # Top processes by CPU & Memory
        top_cpu = sorted(processes, key=lambda x: x["cpu_pct"], reverse=True)[:5]
        top_mem = sorted(processes, key=lambda x: x["mem_pct"], reverse=True)[:5]

        structured_data = {
            "collection_timestamp": datetime.now(timezone.utc).isoformat(),
            "total_processes": total_procs,
            "user_distribution": user_counts,
            "suspicious_indicators_count": len(suspicious_flags),
            "suspicious_indicators": suspicious_flags,
            "top_cpu_processes": top_cpu,
            "top_mem_processes": top_mem,
            "processes": processes
        }

        # Save artifacts
        raw_path = storage.save_raw("processes.txt", raw_content)
        json_path = storage.save_json("processes.json", structured_data)
        csv_path = storage.save_csv("processes.csv", processes)

        return {
            "collector": self.name,
            "total_processes": total_procs,
            "suspicious_flags": len(suspicious_flags),
            "artifacts": [str(raw_path.name), str(json_path.name), str(csv_path.name)]
        }
