"""
Logged-in Users and User Activity Evidence Collector for macOS.
"""

from datetime import datetime, timezone
from typing import Dict, Any, List

from triage.collectors.base import BaseCollector
from triage.config import run_command
from triage.engine.storage import StorageManager

class UserCollector(BaseCollector):
    """Collects logged-in users, active sessions, login history, and local user accounts on macOS."""

    name = "users"
    description = "Collects active user sessions, login history, and macOS Directory Services user accounts"

    def collect(self, storage: StorageManager) -> Dict[str, Any]:
        raw_outputs = []

        # 1. Currently logged-in users (who)
        code_who, out_who, err_who = run_command(["who"])
        raw_outputs.append(f"=== who ===\n{out_who if code_who == 0 else err_who}\n")
        
        active_sessions: List[Dict[str, str]] = []
        if code_who == 0:
            for line in out_who.strip().splitlines():
                parts = line.split()
                if len(parts) >= 3:
                    user = parts[0]
                    line_tty = parts[1]
                    login_time = " ".join(parts[2:5]) if len(parts) >= 5 else parts[2]
                    from_host = parts[5] if len(parts) >= 6 else "local"
                    active_sessions.append({
                        "user": user,
                        "terminal": line_tty,
                        "login_time": login_time,
                        "from_host": from_host
                    })

        # 2. Detailed session activity (w)
        code_w, out_w, err_w = run_command(["w"])
        raw_outputs.append(f"=== w ===\n{out_w if code_w == 0 else err_w}\n")

        # 3. Recent login & reboot history (last -n 25)
        code_last, out_last, err_last = run_command(["last", "-n", "25"])
        raw_outputs.append(f"=== last -n 25 ===\n{out_last if code_last == 0 else err_last}\n")

        login_history: List[Dict[str, str]] = []
        if code_last == 0:
            for line in out_last.strip().splitlines():
                if line and not line.startswith("wtmp begins"):
                    parts = line.split()
                    if len(parts) >= 4:
                        login_history.append({
                            "user": parts[0],
                            "terminal": parts[1],
                            "event_details": " ".join(parts[2:])
                        })

        # 4. Local User Accounts via macOS Directory Services (dscl)
        code_dscl, out_dscl, err_dscl = run_command(["dscl", ".", "-list", "/Users"])
        raw_outputs.append(f"=== dscl . -list /Users ===\n{out_dscl if code_dscl == 0 else err_dscl}\n")

        local_users = []
        system_accounts = []
        if code_dscl == 0:
            for account in out_dscl.strip().splitlines():
                account = account.strip()
                if account:
                    if account.startswith("_"):
                        system_accounts.append(account)
                    else:
                        local_users.append(account)

        structured_data = {
            "collection_timestamp": datetime.now(timezone.utc).isoformat(),
            "active_session_count": len(active_sessions),
            "active_sessions": active_sessions,
            "login_history_records": len(login_history),
            "login_history": login_history,
            "human_user_accounts": local_users,
            "system_service_accounts_count": len(system_accounts),
            "system_service_accounts": system_accounts
        }

        # Flatten active sessions & user accounts for CSV
        csv_rows: List[Dict[str, str]] = []
        for sess in active_sessions:
            csv_rows.append({
                "type": "ACTIVE_SESSION",
                "username": sess["user"],
                "details": f"TTY: {sess['terminal']}, Host: {sess['from_host']}, Login: {sess['login_time']}"
            })
        for user in local_users:
            csv_rows.append({
                "type": "LOCAL_USER_ACCOUNT",
                "username": user,
                "details": "Standard macOS User Account"
            })

        # Save artifacts
        raw_content = "\n".join(raw_outputs)
        raw_path = storage.save_raw("users.txt", raw_content)
        json_path = storage.save_json("users.json", structured_data)
        csv_path = storage.save_csv("users.csv", csv_rows)

        return {
            "collector": self.name,
            "active_sessions": len(active_sessions),
            "human_users": len(local_users),
            "artifacts": [str(raw_path.name), str(json_path.name), str(csv_path.name)]
        }
