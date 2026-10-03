#!/usr/bin/env python3
"""
Endpoint Forensic Snapshot & Triage Kit (macOS)
Main CLI Controller
"""

import sys
import argparse
from pathlib import Path

from triage import __version__
from triage.config import DEFAULT_OUTPUT_DIR, setup_logger
from triage.engine.storage import StorageManager
from triage.engine.manifest import ManifestManager
from triage.engine.verifier import EvidenceVerifier
from triage.reporters.html_reporter import HTMLReporter

from triage.collectors.system_info import SystemInfoCollector
from triage.collectors.processes import ProcessCollector
from triage.collectors.users import UserCollector
from triage.collectors.network import NetworkCollector
from triage.collectors.logs import LogCollector

def cmd_collect(args, logger):
    """Executes full evidence collection pipeline."""
    output_dir = Path(args.output) if args.output else DEFAULT_OUTPUT_DIR
    logger.info(f"Initializing forensic triage case in: {output_dir}")

    # 1. Setup Storage Manager
    storage = StorageManager(base_output_dir=output_dir, case_id=args.case_id)
    logger.info(f"Case ID created: {storage.case_id}")

    # 2. Run Evidence Collectors
    collectors = [
        SystemInfoCollector(),
        ProcessCollector(),
        UserCollector(),
        NetworkCollector(),
        LogCollector()
    ]

    print("\n" + "="*60)
    print(f"  ENDPOINT FORENSIC TRIAGE KIT - CASE {storage.case_id}")
    print("="*60)

    for col in collectors:
        logger.info(f"[+] Collecting: {col.description}...")
        try:
            summary = col.collect(storage)
            logger.info(f"    └─ Success! Artifacts saved: {', '.join(summary['artifacts'])}")
        except Exception as e:
            logger.error(f"    └─ Error running collector {col.name}: {str(e)}")

    # 3. Generate Cryptographic Manifest
    logger.info("[+] Building SHA-256 Evidence Manifest & Chain of Custody...")
    manifest_mgr = ManifestManager(storage)
    manifest_path = manifest_mgr.generate_manifest()
    logger.info(f"    └─ Manifest written to: {manifest_path.name}")

    # 4. Generate HTML Analyst Report
    logger.info("[+] Generating HTML Analyst Forensic Report...")
    reporter = HTMLReporter(storage.case_dir)
    report_path = reporter.generate()
    logger.info(f"    └─ Report generated: {report_path.name}")

    print("\n" + "="*60)
    print("  ACQUISITION COMPLETE")
    print("="*60)
    print(f"  Case Directory : {storage.case_dir.resolve()}")
    print(f"  Manifest File  : {manifest_path.resolve()}")
    print(f"  HTML Report    : {report_path.resolve()}")
    print("="*60 + "\n")

    return storage.case_dir

def cmd_verify(args, logger):
    """Verifies evidence directory integrity against manifest.json."""
    case_dir = Path(args.case).resolve()
    logger.info(f"Verifying evidence integrity for: {case_dir}")

    res = EvidenceVerifier.verify_case(case_dir)

    print("\n" + "="*60)
    print(f"  EVIDENCE INTEGRITY VERIFICATION REPORT")
    print(f"  Case Directory: {case_dir.name}")
    print("="*60)

    if "error" in res:
        logger.error(f"Verification Failure: {res['error']}")
        sys.exit(1)

    print(f"  Total Files Recorded : {res['total_files']}")
    print(f"  Hashes Verified OK   : {res['passed_files']}")
    print(f"  Hash Mismatches      : {res['failed_files']}")
    print(f"  Missing Files        : {res['missing_files']}")
    print(f"  Untracked Files      : {res['untracked_files']}")
    print("-" * 60)

    for d in res.get("details", []):
        status = d["status"]
        rel_path = d["relative_path"]
        if status == "MATCH":
            print(f"  [✓ MATCH]     {rel_path}")
        elif status == "MISMATCH":
            print(f"  [⚠️ MISMATCH] {rel_path} --> TAMPERED!")
        elif status == "MISSING":
            print(f"  [❌ MISSING]  {rel_path}")
        elif status == "UNTRACKED":
            print(f"  [❓ UNTRACKED]{rel_path}")

    print("="*60)
    if res["verified_ok"]:
        print("  STATUS: INTEGRITY VERIFIED - ALL EVIDENCE MATCHES MANIFEST ✓")
    else:
        print("  STATUS: INTEGRITY FAILURE - EVIDENTIAL TAMPERING DETECTED ⚠️")
    print("="*60 + "\n")

def cmd_report(args, logger):
    """Re-generates HTML report from case JSON evidence files."""
    case_dir = Path(args.case).resolve()
    logger.info(f"Re-generating HTML report for: {case_dir}")
    reporter = HTMLReporter(case_dir)
    report_path = reporter.generate()
    logger.info(f"Report updated at: {report_path.resolve()}")

def main():
    parser = argparse.ArgumentParser(
        description="Endpoint Forensic Snapshot & Triage Kit (macOS Academic Digital Forensics Tool)",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose debug logging")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    # Command: collect
    p_collect = subparsers.add_parser("collect", help="Collect system evidence snapshot, build manifest & report")
    p_collect.add_argument("-o", "--output", help="Custom output directory for case storage")
    p_collect.add_argument("--case-id", help="Optional explicit Case ID string")

    # Command: verify
    p_verify = subparsers.add_parser("verify", help="Verify evidence SHA-256 integrity against manifest.json")
    p_verify.add_argument("-c", "--case", required=True, help="Path to evidence case directory")

    # Command: report
    p_report = subparsers.add_parser("report", help="Re-generate HTML forensic analyst report")
    p_report.add_argument("-c", "--case", required=True, help="Path to evidence case directory")

    args = parser.parse_args()
    logger = setup_logger(verbose=args.verbose)

    if not args.command or args.command == "collect":
        cmd_collect(args, logger)
    elif args.command == "verify":
        cmd_verify(args, logger)
    elif args.command == "report":
        cmd_report(args, logger)
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
