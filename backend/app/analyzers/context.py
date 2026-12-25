import re

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class AnalysisContext:
    analysis_id: str
    apk_path: Path
    sha256: str
    def __post_init__(self):
        if not self.analysis_id.strip():
            raise ValueError("Analysis ID cannot be empty.")
        resolved_path = Path(self.apk_path).resolve()
        if not resolved_path.is_file():
            raise FileNotFoundError(
                f"APK file does not exist: {resolved_path}"
            )
        if not re.fullmatch(r"[a-fA-F0-9]{64}", self.sha256):
            raise ValueError("Invalid SHA-256 hash.")
        object.__setattr__(self, "apk_path", resolved_path)
        object.__setattr__(self, "sha256", self.sha256.lower())
    @property
    def file_name(self) -> str:
        return self.apk_path.name