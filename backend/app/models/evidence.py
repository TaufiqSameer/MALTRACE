from pydantic import BaseModel,ConfigDict,Field
from typing import Any,Literal

class EvidenceSubject(BaseModel):
    model_config = ConfigDict(extra="forbid",populate_by_name=True)
    container: str | None = None
    class_name: str | None = Field(default=None, alias="class")
    method: str | None = None
    file_offset: int | None = Field(default=None, ge=0)
    architecture: str | None = None
    
class EvidenceOrigin(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        populate_by_name=True
    )
    label: Literal["app","known_library","framework","unknown"]
    basis: str = Field(min_length=1)
    confidence: float = Field(
        ge=0.0,
        le=1.0
    )
class Evidence(BaseModel):
    model_config = ConfigDict( extra="forbid",populate_by_name=True)
    schema_version: Literal["0.1"] = "0.1"
    id: str = Field(min_length=1)
    analyzer: str = Field(min_length=1)
    analyzer_version: str = Field(min_length=1)
    kind: Literal["observation","inference","hypothesis" ]

    category: str = Field(min_length=1)

    summary: str = Field(min_length=1)
    subject: EvidenceSubject

    origin: EvidenceOrigin

    confidence: float = Field(
        ge=0.0,
        le=1.0
    )
    severity: Literal["informational","low","medium","high","critical"]
    reachability: Literal[
        "reachable_from_entrypoint",
        "reachable_from_exported_component",
        "not_reached",
        "unknown",
    ] | None = None

    limitations: list[str] = Field(default_factory=list)

    refs: list[str] = Field(default_factory=list)

    raw: dict[str, Any] = Field(default_factory=dict)