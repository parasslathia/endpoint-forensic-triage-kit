"""
Storage manager for organizing collected forensic evidence into structured case directories.
"""

import json
import csv
from datetime import datetime
from pathlib import Path
from typing import Any, List, Dict

class StorageManager:
    """Manages creation and file saving for a forensic case directory."""

    def __init__(self, base_output_dir: Path, case_id: str = None):
        if not case_id:
            case_id = f"case_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        
        self.case_id = case_id
        self.case_dir = base_output_dir / self.case_id
        self.raw_dir = self.case_dir / "raw"
        self.json_dir = self.case_dir / "json"
        self.csv_dir = self.case_dir / "csv"

        self._initialize_directories()

    def _initialize_directories(self):
        """Creates the required folder hierarchy."""
        self.case_dir.mkdir(parents=True, exist_ok=True)
        self.raw_dir.mkdir(exist_ok=True)
        self.json_dir.mkdir(exist_ok=True)
        self.csv_dir.mkdir(exist_ok=True)

    def save_raw(self, filename: str, content: str) -> Path:
        """Saves unparsed command output to raw directory."""
        if not filename.endswith('.txt'):
            filename += '.txt'
        file_path = self.raw_dir / filename
        file_path.write_text(content, encoding='utf-8', errors='replace')
        return file_path

    def save_json(self, filename: str, data: Any) -> Path:
        """Saves structured data as formatted JSON."""
        if not filename.endswith('.json'):
            filename += '.json'
        file_path = self.json_dir / filename
        with open(file_path, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, default=str)
        return file_path

    def save_csv(self, filename: str, data: List[Dict[str, Any]]) -> Path:
        """Saves tabular dictionary data to CSV format."""
        if not filename.endswith('.csv'):
            filename += '.csv'
        file_path = self.csv_dir / filename
        
        if not data:
            # Create an empty CSV file if data is empty
            file_path.write_text("", encoding='utf-8')
            return file_path

        fieldnames = list(data[0].keys())
        with open(file_path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(data)
            
        return file_path

    def get_all_evidence_files(self) -> List[Path]:
        """Returns list of all files collected in the case directory (excluding manifest/reports)."""
        files = []
        for subfolder in [self.raw_dir, self.json_dir, self.csv_dir]:
            if subfolder.exists():
                for p in subfolder.glob("**/*"):
                    if p.is_file():
                        files.append(p)
        return sorted(files)
