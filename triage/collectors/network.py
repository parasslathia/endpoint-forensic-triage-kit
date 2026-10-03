"""
Network Connections and Sockets Evidence Collector for macOS.
"""

from datetime import datetime, timezone
from typing import Dict, Any, List

from triage.collectors.base import BaseCollector
from triage.config import run_command
from triage.engine.storage import StorageManager

class NetworkCollector(BaseCollector):
    """Collects active TCP/UDP connections, listening ports, network interfaces, and process socket mappings."""

    name = "network"
    description = "Collects active TCP/UDP network connections, open sockets, listening ports (lsof/netstat), and IP interfaces"

    def collect(self, storage: StorageManager) -> Dict[str, Any]:
        raw_outputs = []

        # 1. netstat -an
        code_net, out_net, err_net = run_command(["netstat", "-an"])
        raw_outputs.append(f"=== netstat -an ===\n{out_net if code_net == 0 else err_net}\n")

        # 2. lsof -i -P -n (process to socket mapping)
        code_lsof, out_lsof, err_lsof = run_command(["lsof", "-i", "-P", "-n"])
        raw_outputs.append(f"=== lsof -i -P -n ===\n{out_lsof if code_lsof == 0 else err_lsof}\n")

        # 3. ifconfig (interfaces)
        code_if, out_if, err_if = run_command(["ifconfig"])
        raw_outputs.append(f"=== ifconfig ===\n{out_if if code_if == 0 else err_if}\n")

        # Parse lsof sockets into structured records
        listening_ports: List[Dict[str, Any]] = []
        established_connections: List[Dict[str, Any]] = []
        parsed_sockets: List[Dict[str, Any]] = []

        if code_lsof == 0:
            lines = out_lsof.strip().splitlines()
            if len(lines) > 1:
                # COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME
                for line in lines[1:]:
                    parts = line.split(maxsplit=8)
                    if len(parts) >= 9:
                        cmd = parts[0]
                        pid = parts[1]
                        user = parts[2]
                        fd = parts[3]
                        proto = parts[4]
                        name = parts[8]

                        socket_entry = {
                            "command": cmd,
                            "pid": int(pid) if pid.isdigit() else pid,
                            "user": user,
                            "protocol": proto,
                            "connection_info": name
                        }
                        parsed_sockets.append(socket_entry)

                        if "LISTEN" in name:
                            listening_ports.append(socket_entry)
                        elif "ESTABLISHED" in name:
                            established_connections.append(socket_entry)

        # Parse active interfaces from ifconfig
        interfaces: List[Dict[str, str]] = []
        current_if = None
        if code_if == 0:
            for line in out_if.splitlines():
                if line and not line.startswith("\t") and ":" in line:
                    if_name = line.split(":")[0].strip()
                    current_if = {"interface": if_name, "ips": []}
                    interfaces.append(current_if)
                elif line.startswith("\tinet ") and current_if:
                    parts = line.strip().split()
                    if len(parts) >= 2:
                        current_if["ips"].append(parts[1])

        structured_data = {
            "collection_timestamp": datetime.now(timezone.utc).isoformat(),
            "total_open_sockets": len(parsed_sockets),
            "listening_ports_count": len(listening_ports),
            "established_connections_count": len(established_connections),
            "listening_ports": listening_ports,
            "established_connections": established_connections,
            "interfaces": interfaces,
            "all_sockets": parsed_sockets
        }

        # Save artifacts
        raw_content = "\n".join(raw_outputs)
        raw_path = storage.save_raw("network.txt", raw_content)
        json_path = storage.save_json("network.json", structured_data)
        csv_path = storage.save_csv("network.csv", parsed_sockets)

        return {
            "collector": self.name,
            "listening_ports": len(listening_ports),
            "established_connections": len(established_connections),
            "artifacts": [str(raw_path.name), str(json_path.name), str(csv_path.name)]
        }
