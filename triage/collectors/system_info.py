"""
System Information Evidence Collector for macOS.
"""

import platform
import socket

from datetime import datetime, timezone
from typing import Dict, Any, List

from triage.collectors.base import BaseCollector
from triage.config import run_command
from triage.engine.storage import StorageManager

class SystemInfoCollector(BaseCollector):
    """Collects OS version, hardware specifications, kernel parameters, SIP status, and disk mounts."""

    name = "system_info"
    description = "Collects OS version, kernel info, hardware specs, SIP status, and disk mounts"

    def collect(self, storage: StorageManager) -> Dict[str, Any]:
        raw_outputs = []
        
        # 1. OS Version (sw_vers)
        code, out_sw, err_sw = run_command(["sw_vers"])
        raw_outputs.append(f"=== sw_vers ===\n{out_sw if code == 0 else err_sw}\n")
        
        os_name = "macOS"
        os_version = "Unknown"
        build_version = "Unknown"
        if code == 0:
            for line in out_sw.splitlines():
                if ":" in line:
                    key, val = line.split(":", 1)
                    key, val = key.strip(), val.strip()
                    if key == "ProductName":
                        os_name = val
                    elif key == "ProductVersion":
                        os_version = val
                    elif key == "BuildVersion":
                        build_version = val

        # 2. Kernel & Architecture (uname -a)
        code, out_uname, err_uname = run_command(["uname", "-a"])
        raw_outputs.append(f"=== uname -a ===\n{out_uname if code == 0 else err_uname}\n")
        kernel_str = out_uname.strip() if code == 0 else "Unknown"

        # 3. SIP Status (csrutil status)
        code, out_sip, err_sip = run_command(["csrutil", "status"])
        raw_outputs.append(f"=== csrutil status ===\n{out_sip if code == 0 else err_sip}\n")
        sip_status = out_sip.strip() if code == 0 else "Unknown / Permission Required"

        # 4. Hardware Sysctl parameters
        sysctl_keys = [
            "hw.model", "hw.machine", "hw.ncpu", "hw.physicalcpu", 
            "hw.logicalcpu", "hw.memsize", "machdep.cpu.brand_string", "kern.boottime"
        ]
        code, out_sysctl, err_sysctl = run_command(["sysctl"] + sysctl_keys)
        raw_outputs.append(f"=== sysctl ===\n{out_sysctl if code == 0 else err_sysctl}\n")
        
        sysctl_data = {}
        if code == 0:
            for line in out_sysctl.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    sysctl_data[k.strip()] = v.strip()

        # Format RAM size nicely (bytes to GB)
        mem_bytes = int(sysctl_data.get("hw.memsize", "0"))
        ram_gb = round(mem_bytes / (1024 ** 3), 2) if mem_bytes > 0 else "Unknown"

        # 5. Disk Usage (df -h)
        code, out_df, err_df = run_command(["df", "-h"])
        raw_outputs.append(f"=== df -h ===\n{out_df if code == 0 else err_df}\n")
        
        disks: List[Dict[str, str]] = []
        if code == 0:
            lines = out_df.strip().splitlines()
            if len(lines) > 1:
                for line in lines[1:]:
                    parts = line.split(maxsplit=8)
                    if len(parts) >= 6:
                        disks.append({
                            "filesystem": parts[0],
                            "size": parts[1],
                            "used": parts[2],
                            "available": parts[3],
                            "capacity": parts[4],
                            "mounted_on": parts[-1]
                        })

        # Structured Data compilation
        structured_info = {
            "collection_timestamp": datetime.now(timezone.utc).isoformat(),
            "hostname": socket.gethostname(),
            "os_name": os_name,
            "os_version": os_version,
            "build_version": build_version,
            "kernel": kernel_str,
            "architecture": platform.machine(),
            "processor": sysctl_data.get("machdep.cpu.brand_string", platform.processor()),
            "physical_cpus": sysctl_data.get("hw.physicalcpu", "Unknown"),
            "logical_cpus": sysctl_data.get("hw.logicalcpu", "Unknown"),
            "ram_gb": ram_gb,
            "boot_time_sysctl": sysctl_data.get("kern.boottime", "Unknown"),
            "sip_status": sip_status,
            "mounted_disks": disks
        }

        # Flatten for CSV representation
        csv_flat = [{
            "property": key,
            "value": str(val) if not isinstance(val, list) else f"{len(val)} mounts"
        } for key, val in structured_info.items()]

        # Save artifacts
        raw_content = "\n".join(raw_outputs)
        raw_path = storage.save_raw("system_info.txt", raw_content)
        json_path = storage.save_json("system_info.json", structured_info)
        csv_path = storage.save_csv("system_info.csv", csv_flat)

        return {
            "collector": self.name,
            "hostname": structured_info["hostname"],
            "os": f"{os_name} {os_version} ({build_version})",
            "ram_gb": ram_gb,
            "artifacts": [str(raw_path.name), str(json_path.name), str(csv_path.name)]
        }
