from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.models.analyzer_result import AnalyzerResult
from app.models.evidence import Evidence


class AnalysisReport(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        populate_by_name=True,
    )

    schema_version: Literal["0.1"] = "0.1"

    analysis_id: str = Field(min_length=1)
    file_name: str = Field(min_length=1)

    sha256: str = Field(
        pattern=r"^[a-fA-F0-9]{64}$"
    )

    status: Literal["ok", "partial", "failed"]

    analyzer_results: list[AnalyzerResult] = Field(
        min_length=1
    )

    evidence: list[Evidence] = Field(
        default_factory=list
    )