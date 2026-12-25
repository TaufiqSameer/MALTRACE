from typing import Literal,Any

from pydantic import BaseModel, ConfigDict, Field

from app.models.evidence import Evidence

class AnalyzerResult(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        populate_by_name=True
    )
    analyzer: str = Field(min_length=1)
    analyzer_version: str = Field(min_length=1)
    status: Literal[
        "ok",
        "partial",
        "failed",
        "skipped"
    ]
    metadata: dict[str, Any] = Field(
    default_factory=dict
)
    evidence: list[Evidence] = Field(
        default_factory=list
    )
    error: str | None = None
    warnings: list[str] = Field(
        default_factory=list
    )