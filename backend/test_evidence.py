import pytest
from pydantic import ValidationError

from app.models.evidence import (
    Evidence,
    EvidenceOrigin,
    EvidenceSubject,
)


def create_valid_evidence(**overrides):
    data = {
        "id": "ev_000123",
        "analyzer": "dex.invocations",
        "analyzer_version": "0.1.0",
        "kind": "observation",
        "category": "dynamic_code_loading",
        "summary": "DexClassLoader invocation identified",
        "subject": EvidenceSubject(
            container="classes.dex",
            class_name="Lcom/example/Foo;",
            method="load",
        ),
        "origin": EvidenceOrigin(
            label="app",
            basis="package_prefix",
            confidence=0.95,
        ),
        "confidence": 0.95,
        "severity": "medium",
        "limitations": [
            "Invocation presence does not prove execution."
        ],
    }

    data.update(overrides)
    return Evidence(**data)


def test_evidence_subject_serializes_class_alias():
    subject = EvidenceSubject(
        class_name="Lcom/example/Foo;"
    )

    result = subject.model_dump(by_alias=True)

    assert result["class"] == "Lcom/example/Foo;"
    assert "class_name" not in result


def test_evidence_subject_rejects_negative_offset():
    with pytest.raises(ValidationError):
        EvidenceSubject(file_offset=-1)


def test_evidence_origin_accepts_valid_confidence():
    origin = EvidenceOrigin(
        label="known_library",
        basis="package_prefix",
        confidence=0.85,
    )

    assert origin.confidence == 0.85


@pytest.mark.parametrize("confidence", [-0.1, 1.1])
def test_evidence_origin_rejects_invalid_confidence(confidence):
    with pytest.raises(ValidationError):
        EvidenceOrigin(
            label="app",
            basis="package_prefix",
            confidence=confidence,
        )


def test_evidence_origin_rejects_unknown_label():
    with pytest.raises(ValidationError):
        EvidenceOrigin(
            label="random",
            basis="package_prefix",
            confidence=0.8,
        )


def test_evidence_accepts_valid_record():
    evidence = create_valid_evidence()

    assert evidence.id == "ev_000123"
    assert evidence.kind == "observation"
    assert evidence.severity == "medium"


def test_evidence_rejects_invalid_kind():
    with pytest.raises(ValidationError):
        create_valid_evidence(kind="suspicious")


def test_evidence_rejects_invalid_severity():
    with pytest.raises(ValidationError):
        create_valid_evidence(severity="extreme")


def test_evidence_default_collections_are_independent():
    first = create_valid_evidence()
    second = create_valid_evidence(id="ev_000124")

    first.refs.append("ev_000999")
    first.raw["source"] = "test"

    assert second.refs == []
    assert second.raw == {}
    
def test_evidence_accepts_unknown_reachability():

    evidence = Evidence(
        id="ev_unknown_reachability",
        analyzer="dex.behavior",
        analyzer_version="0.1.0",
        kind="observation",
        category="sensitive_api_reference",
        summary="Sensitive API reference identified.",
        subject=EvidenceSubject(
            class_name="Lcom/example/app/MainActivity;",
            method="onCreate",
        ),
        origin=EvidenceOrigin(
            label="app",
            basis="class_namespace_matches_manifest_package",
            confidence=0.9,
        ),
        confidence=1.0,
        severity="informational",
        reachability="unknown",
    )

    assert evidence.reachability == "unknown"