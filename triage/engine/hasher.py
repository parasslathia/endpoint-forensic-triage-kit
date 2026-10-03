"""
SHA-256 cryptographic hashing engine for evidence integrity and chain of custody.
"""

import hashlib
from pathlib import Path

def calculate_sha256(file_path: Path) -> str:
    """
    Computes the SHA-256 hash of a file using streaming 64KB blocks.
    Memory safe even for large evidence files.
    """
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for byte_block in iter(lambda: f.read(65536), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()

def calculate_sha256_bytes(data: bytes) -> str:
    """Computes SHA-256 hash directly from bytes."""
    return hashlib.sha256(data).hexdigest()
