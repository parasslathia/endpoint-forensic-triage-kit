"""
Configuration and common utilities for Endpoint Forensic Snapshot & Triage Kit.
"""

import os
import sys
import subprocess
import logging
from pathlib import Path

# Project paths
BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT_DIR = BASE_DIR / "cases"

# Command execution defaults
DEFAULT_TIMEOUT = 15  # seconds per shell command

# Logger configuration
def setup_logger(verbose: bool = False) -> logging.Logger:
    """Configures and returns the triage logger."""
    logger = logging.getLogger("TriageKit")
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    
    # Avoid duplicate handlers if called multiple times
    if not logger.handlers:
        ch = logging.StreamHandler(sys.stdout)
        ch.setLevel(logging.DEBUG if verbose else logging.INFO)
        formatter = logging.Formatter(
            '[%(asctime)s] [%(levelname)s] %(message)s',
            datefmt='%H:%M:%S'
        )
        ch.setFormatter(formatter)
        logger.addHandler(ch)
        
    return logger

def run_command(cmd: list, timeout: int = DEFAULT_TIMEOUT) -> tuple[int, str, str]:
    """
    Safely execute a system shell command with timeout and error handling.
    Returns (returncode, stdout_str, stderr_str).
    """
    try:
        res = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            errors='replace'
        )
        return res.returncode, res.stdout, res.stderr
    except subprocess.TimeoutExpired:
        return -1, "", f"Command '{' '.join(cmd)}' timed out after {timeout} seconds."
    except Exception as e:
        return -1, "", f"Execution error for '{' '.join(cmd)}': {str(e)}"
