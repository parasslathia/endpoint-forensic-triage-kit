"""
Base Abstract Collector definition for evidence collection modules.
"""

from abc import ABC, abstractmethod
from typing import Dict, Any
from triage.engine.storage import StorageManager

class BaseCollector(ABC):
    """Abstract Base Class for all forensic evidence collectors."""

    name: str = "base_collector"
    description: str = "Base evidence collector"

    @abstractmethod
    def collect(self, storage: StorageManager) -> Dict[str, Any]:
        """
        Executes evidence collection, saves artifacts to storage,
        and returns a summary dictionary of collected metadata.
        """
        pass
