"""
HTML Forensic Analyst Report Generator.
Produces a self-contained, interactive HTML evidence report with integrity badges and tabulated artifacts.
"""

import json
import html
from pathlib import Path
from typing import Dict, Any, List

from triage.engine.verifier import EvidenceVerifier

class HTMLReporter:
    """Generates a styled, standalone HTML report for a case directory."""

    def __init__(self, case_dir: Path):
        self.case_dir = Path(case_dir)
        self.json_dir = self.case_dir / "json"

    def _load_json(self, filename: str) -> Dict[str, Any]:
        path = self.json_dir / filename
        if path.exists():
            try:
                with open(path, 'r', encoding='utf-8') as f:
                    return json.load(f)
            except Exception:
                return {}
        return {}

    def generate(self) -> Path:
        """Generates forensic_report.html inside case_dir and returns path."""
        # Load evidence JSONs
        sys_data = self._load_json("system_info.json")
        proc_data = self._load_json("processes.json")
        user_data = self._load_json("users.json")
        net_data = self._load_json("network.json")
        log_data = self._load_json("logs.json")

        # Load manifest
        manifest_path = self.case_dir / "manifest.json"
        manifest_data = {}
        if manifest_path.exists():
            try:
                with open(manifest_path, 'r', encoding='utf-8') as f:
                    manifest_data = json.load(f)
            except Exception:
                pass

        # Perform live verification
        verif_result = EvidenceVerifier.verify_case(self.case_dir)

        # Build HTML content
        report_html = self._build_html(
            sys_data, proc_data, user_data, net_data, log_data, manifest_data, verif_result
        )

        output_path = self.case_dir / "forensic_report.html"
        output_path.write_text(report_html, encoding='utf-8')
        return output_path

    def _build_html(
        self, 
        sys_info: Dict[str, Any], 
        procs: Dict[str, Any], 
        users: Dict[str, Any], 
        net: Dict[str, Any], 
        logs: Dict[str, Any], 
        manifest: Dict[str, Any], 
        verif: Dict[str, Any]
    ) -> str:
        case_info = manifest.get("case_info", {})
        case_id = html.escape(case_info.get("case_id", self.case_dir.name))
        hostname = html.escape(sys_info.get("hostname", case_info.get("hostname", "Unknown")))
        os_ver = html.escape(f"{sys_info.get('os_name', 'macOS')} {sys_info.get('os_version', '')} ({sys_info.get('build_version', '')})")
        timestamp = html.escape(case_info.get("acquisition_timestamp", "N/A"))

        # Integrity Status Badge
        if verif.get("verified_ok"):
            integrity_badge = '<span class="badge badge-success">✓ INTEGRITY VERIFIED (ALL HASHES MATCH)</span>'
        else:
            failed = verif.get("failed_files", 0)
            missing = verif.get("missing_files", 0)
            integrity_badge = f'<span class="badge badge-danger">⚠️ TAMPER WARNING ({failed} modified, {missing} missing)</span>'

        # Process Rows
        proc_rows_html = ""
        for p in procs.get("processes", []):
            u = html.escape(str(p.get("user", "")))
            pid = html.escape(str(p.get("pid", "")))
            cpu = html.escape(str(p.get("cpu_pct", "")))
            mem = html.escape(str(p.get("mem_pct", "")))
            started = html.escape(str(p.get("started", "")))
            cmd = html.escape(str(p.get("command", "")))
            proc_rows_html += f"<tr><td>{pid}</td><td>{u}</td><td>{cpu}%</td><td>{mem}%</td><td>{started}</td><td class='code-cell'>{cmd}</td></tr>"

        # Suspicious Process Alert Rows
        suspicious_rows_html = ""
        for s in procs.get("suspicious_indicators", []):
            rule = html.escape(s.get("rule", ""))
            pid = html.escape(str(s.get("pid", "")))
            desc = html.escape(s.get("description", ""))
            cmd = html.escape(s.get("command", ""))
            suspicious_rows_html += f"<tr class='highlight-danger'><td><span class='badge badge-danger'>{rule}</span></td><td>{pid}</td><td>{desc}</td><td class='code-cell'>{cmd}</td></tr>"

        if not suspicious_rows_html:
            suspicious_rows_html = "<tr><td colspan='4' class='text-muted'>No high-risk process anomalies flagged.</td></tr>"

        # Listening Ports Rows
        listen_rows_html = ""
        for lp in net.get("listening_ports", []):
            cmd = html.escape(str(lp.get("command", "")))
            pid = html.escape(str(lp.get("pid", "")))
            proto = html.escape(str(lp.get("protocol", "")))
            conn = html.escape(str(lp.get("connection_info", "")))
            listen_rows_html += f"<tr><td>{cmd}</td><td>{pid}</td><td><span class='badge badge-info'>{proto}</span></td><td class='code-cell'>{conn}</td></tr>"

        if not listen_rows_html:
            listen_rows_html = "<tr><td colspan='4' class='text-muted'>No active listening sockets recorded.</td></tr>"

        # Active Users Rows
        user_rows_html = ""
        for u in users.get("active_sessions", []):
            usr = html.escape(str(u.get("user", "")))
            tty = html.escape(str(u.get("terminal", "")))
            ltime = html.escape(str(u.get("login_time", "")))
            host = html.escape(str(u.get("from_host", "")))
            user_rows_html += f"<tr><td><strong>{usr}</strong></td><td>{tty}</td><td>{ltime}</td><td>{host}</td></tr>"

        if not user_rows_html:
            user_rows_html = "<tr><td colspan='4' class='text-muted'>No active terminal sessions.</td></tr>"

        # Evidence Manifest Files Table
        manifest_files_html = ""
        for file_entry in manifest.get("files", []):
            fname = html.escape(file_entry.get("filename", ""))
            cat = html.escape(file_entry.get("category", ""))
            size = file_entry.get("size_bytes", 0)
            sha = html.escape(file_entry.get("sha256", ""))
            manifest_files_html += f"<tr><td><code>{fname}</code></td><td><span class='badge badge-neutral'>{cat}</span></td><td>{size} B</td><td><code class='hash-code'>{sha}</code></td></tr>"

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Forensic Analyst Report - {case_id}</title>
    <style>
        :root {{
            --bg-color: #0f172a;
            --card-bg: #1e293b;
            --card-border: #334155;
            --text-primary: #f8fafc;
            --text-secondary: #94a3b8;
            --accent-blue: #38bdf8;
            --accent-green: #22c55e;
            --accent-red: #ef4444;
            --accent-amber: #f59e0b;
            --font-main: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        }}

        body {{
            background-color: var(--bg-color);
            color: var(--text-primary);
            font-family: var(--font-main);
            margin: 0;
            padding: 2rem;
            line-height: 1.5;
        }}

        .container {{
            max-width: 1280px;
            margin: 0 auto;
        }}

        header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-bottom: 1px solid var(--card-border);
            padding-bottom: 1.5rem;
            margin-bottom: 2rem;
        }}

        h1 {{
            font-size: 1.75rem;
            font-weight: 700;
            margin: 0;
            color: var(--accent-blue);
        }}

        .subtitle {{
            color: var(--text-secondary);
            font-size: 0.9rem;
            margin-top: 0.25rem;
        }}

        .badge {{
            padding: 0.35rem 0.75rem;
            border-radius: 9999px;
            font-size: 0.8rem;
            font-weight: 600;
            display: inline-block;
        }}

        .badge-success {{ background-color: rgba(34, 197, 94, 0.15); color: var(--accent-green); border: 1px solid var(--accent-green); }}
        .badge-danger {{ background-color: rgba(239, 68, 68, 0.15); color: var(--accent-red); border: 1px solid var(--accent-red); }}
        .badge-info {{ background-color: rgba(56, 189, 248, 0.15); color: var(--accent-blue); border: 1px solid var(--accent-blue); }}
        .badge-neutral {{ background-color: rgba(148, 163, 184, 0.15); color: var(--text-secondary); border: 1px solid var(--text-secondary); }}

        .grid-summary {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 1.25rem;
            margin-bottom: 2rem;
        }}

        .card {{
            background: var(--card-bg);
            border: 1px solid var(--card-border);
            border-radius: 0.75rem;
            padding: 1.25rem;
        }}

        .card-label {{
            color: var(--text-secondary);
            font-size: 0.8rem;
            text-transform: uppercase;
            letter-spacing: 0.05em;
        }}

        .card-value {{
            font-size: 1.4rem;
            font-weight: 700;
            margin-top: 0.5rem;
            color: var(--text-primary);
        }}

        .nav-tabs {{
            display: flex;
            gap: 0.5rem;
            border-bottom: 1px solid var(--card-border);
            margin-bottom: 1.5rem;
        }}

        .tab-button {{
            background: none;
            border: none;
            color: var(--text-secondary);
            padding: 0.75rem 1.25rem;
            font-size: 0.95rem;
            font-weight: 600;
            cursor: pointer;
            border-bottom: 2px solid transparent;
            transition: all 0.2s ease;
        }}

        .tab-button:hover {{
            color: var(--accent-blue);
        }}

        .tab-button.active {{
            color: var(--accent-blue);
            border-bottom-color: var(--accent-blue);
        }}

        .tab-content {{
            display: none;
        }}

        .tab-content.active {{
            display: block;
        }}

        .table-container {{
            background: var(--card-bg);
            border: 1px solid var(--card-border);
            border-radius: 0.75rem;
            overflow-x: auto;
            margin-bottom: 2rem;
        }}

        table {{
            width: 100%;
            border-collapse: collapse;
            font-size: 0.875rem;
            text-align: left;
        }}

        th {{
            background: #111827;
            color: var(--text-secondary);
            padding: 0.75rem 1rem;
            font-weight: 600;
            border-bottom: 1px solid var(--card-border);
        }}

        td {{
            padding: 0.75rem 1rem;
            border-bottom: 1px solid var(--card-border);
        }}

        tr:last-child td {{
            border-bottom: none;
        }}

        tr:hover td {{
            background-color: rgba(255, 255, 255, 0.02);
        }}

        .highlight-danger td {{
            background-color: rgba(239, 68, 68, 0.08);
        }}

        code, .code-cell {{
            font-family: var(--font-mono);
            font-size: 0.8rem;
            word-break: break-all;
        }}

        .hash-code {{
            color: var(--accent-blue);
        }}

        .search-box {{
            width: 100%;
            padding: 0.75rem 1rem;
            background: var(--card-bg);
            border: 1px solid var(--card-border);
            border-radius: 0.5rem;
            color: var(--text-primary);
            font-size: 0.9rem;
            margin-bottom: 1rem;
            box-sizing: border-border-box;
        }}

        .search-box:focus {{
            outline: none;
            border-color: var(--accent-blue);
        }}

        footer {{
            margin-top: 3rem;
            text-align: center;
            color: var(--text-secondary);
            font-size: 0.8rem;
            border-top: 1px solid var(--card-border);
            padding-top: 1.5rem;
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <div>
                <h1>Endpoint Forensic Snapshot & Triage Report</h1>
                <div class="subtitle">Case ID: <strong>{case_id}</strong> | Hostname: <strong>{hostname}</strong> | Acquired: {timestamp}</div>
            </div>
            <div>
                {integrity_badge}
            </div>
        </header>

        <div class="grid-summary">
            <div class="card">
                <div class="card-label">Operating System</div>
                <div class="card-value" style="font-size: 1.1rem; margin-top: 0.75rem;">{os_ver}</div>
            </div>
            <div class="card">
                <div class="card-label">Total Processes</div>
                <div class="card-value">{procs.get('total_processes', 0)}</div>
            </div>
            <div class="card">
                <div class="card-label">Anomalies Flagged</div>
                <div class="card-value" style="color: {'var(--accent-red)' if procs.get('suspicious_indicators_count', 0) > 0 else 'var(--accent-green)'}">
                    {procs.get('suspicious_indicators_count', 0)}
                </div>
            </div>
            <div class="card">
                <div class="card-label">Listening Sockets</div>
                <div class="card-value">{net.get('listening_ports_count', 0)}</div>
            </div>
            <div class="card">
                <div class="card-label">Active Users</div>
                <div class="card-value">{users.get('active_session_count', 0)}</div>
            </div>
        </div>

        <div class="nav-tabs">
            <button class="tab-button active" onclick="switchTab('tab-manifest')">Evidence Manifest</button>
            <button class="tab-button" onclick="switchTab('tab-system')">System Overview</button>
            <button class="tab-button" onclick="switchTab('tab-processes')">Processes ({procs.get('total_processes', 0)})</button>
            <button class="tab-button" onclick="switchTab('tab-network')">Network Sockets ({net.get('listening_ports_count', 0)})</button>
            <button class="tab-button" onclick="switchTab('tab-users')">Users & Sessions</button>
            <button class="tab-button" onclick="switchTab('tab-logs')">System Logs</button>
        </div>

        <!-- TAB: EVIDENCE MANIFEST -->
        <div id="tab-manifest" class="tab-content active">
            <h2>Chain of Custody & Evidence Manifest</h2>
            <p class="subtitle">Cryptographic SHA-256 hashes generated at acquisition time to prevent evidence tampering.</p>
            <div class="table-container">
                <table>
                    <thead>
                        <tr>
                            <th>File Name</th>
                            <th>Category</th>
                            <th>Size</th>
                            <th>SHA-256 Hash</th>
                        </tr>
                    </thead>
                    <tbody>
                        {manifest_files_html}
                    </tbody>
                </table>
            </div>
        </div>

        <!-- TAB: SYSTEM OVERVIEW -->
        <div id="tab-system" class="tab-content">
            <h2>System & Hardware Details</h2>
            <div class="table-container">
                <table>
                    <thead>
                        <tr><th>Property</th><th>Value</th></tr>
                    </thead>
                    <tbody>
                        <tr><td>Hostname</td><td>{hostname}</td></tr>
                        <tr><td>OS Version</td><td>{os_ver}</td></tr>
                        <tr><td>Kernel</td><td>{sys_info.get('kernel', 'N/A')}</td></tr>
                        <tr><td>Architecture</td><td>{sys_info.get('architecture', 'N/A')}</td></tr>
                        <tr><td>CPU Model</td><td>{sys_info.get('processor', 'N/A')}</td></tr>
                        <tr><td>System RAM</td><td>{sys_info.get('ram_gb', 'N/A')} GB</td></tr>
                        <tr><td>System Integrity Protection (SIP)</td><td>{sys_info.get('sip_status', 'N/A')}</td></tr>
                    </tbody>
                </table>
            </div>
        </div>

        <!-- TAB: PROCESSES -->
        <div id="tab-processes" class="tab-content">
            <h2>Suspicious Triage Indicators</h2>
            <div class="table-container">
                <table>
                    <thead>
                        <tr><th>Rule</th><th>PID</th><th>Description</th><th>Command Line</th></tr>
                    </thead>
                    <tbody>
                        {suspicious_rows_html}
                    </tbody>
                </table>
            </div>

            <h2>Running Processes</h2>
            <input type="text" id="proc-search" class="search-box" placeholder="Search processes by user, PID, or command..." onkeyup="filterTable('proc-search', 'proc-table')">
            <div class="table-container">
                <table id="proc-table">
                    <thead>
                        <tr><th>PID</th><th>User</th><th>CPU%</th><th>Mem%</th><th>Started</th><th>Command Line</th></tr>
                    </thead>
                    <tbody>
                        {proc_rows_html}
                    </tbody>
                </table>
            </div>
        </div>

        <!-- TAB: NETWORK -->
        <div id="tab-network" class="tab-content">
            <h2>Active Listening Sockets</h2>
            <div class="table-container">
                <table>
                    <thead>
                        <tr><th>Process</th><th>PID</th><th>Protocol</th><th>Connection String</th></tr>
                    </thead>
                    <tbody>
                        {listen_rows_html}
                    </tbody>
                </table>
            </div>
        </div>

        <!-- TAB: USERS -->
        <div id="tab-users" class="tab-content">
            <h2>Active Logged-in Sessions</h2>
            <div class="table-container">
                <table>
                    <thead>
                        <tr><th>User</th><th>Terminal</th><th>Login Time</th><th>Remote Host</th></tr>
                    </thead>
                    <tbody>
                        {user_rows_html}
                    </tbody>
                </table>
            </div>
        </div>

        <!-- TAB: LOGS -->
        <div id="tab-logs" class="tab-content">
            <h2>System Event Log Snippets (macOS Unified Logs)</h2>
            <p class="subtitle">Recent system events filtering for errors, failures, and sudo commands.</p>
            <div class="table-container">
                <table>
                    <thead>
                        <tr><th>Timestamp</th><th>Process</th><th>Message</th></tr>
                    </thead>
                    <tbody>
                        {"".join([f"<tr><td>{html.escape(str(l.get('timestamp','')))}</td><td>{html.escape(str(l.get('process','')))}</td><td class='code-cell'>{html.escape(str(l.get('message','')))}</td></tr>" for l in logs.get("unified_logs", [])]) or "<tr><td colspan='3' class='text-muted'>No error or sudo log entries found in recent interval.</td></tr>"}
                    </tbody>
                </table>
            </div>
        </div>

        <footer>
            <p>Generated by <strong>Endpoint Forensic Snapshot & Triage Kit</strong> | Academic Digital Forensics Project</p>
        </footer>
    </div>

    <script>
        function switchTab(tabId) {{
            document.querySelectorAll('.tab-content').forEach(el => el.classList.remove('active'));
            document.querySelectorAll('.tab-button').forEach(el => el.classList.remove('active'));
            document.getElementById(tabId).classList.add('active');
            event.target.classList.add('active');
        }}

        function filterTable(inputId, tableId) {{
            const filter = document.getElementById(inputId).value.toLowerCase();
            const rows = document.getElementById(tableId).getElementsByTagName('tr');
            for (let i = 1; i < rows.length; i++) {{
                const text = rows[i].textContent.toLowerCase();
                rows[i].style.display = text.includes(filter) ? '' : 'none';
            }}
        }}
    </script>
</body>
</html>"""
