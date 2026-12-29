import pytest

from app.analyzers.base import BaseAnalyzer
from app.analyzers.context import AnalysisContext
from app.models.analyzer_result import AnalyzerResult
from app.models.evidence import (
    Evidence,
    EvidenceOrigin,
    EvidenceSubject,
)
from app.services.analysis_orchestrator import AnalysisOrchestrator


def create_context(tmp_path):
    apk_path = tmp_path / "sample.apk"
    apk_path.write_bytes(b"sample APK")

    return AnalysisContext(
        analysis_id="test-analysis-001",
        apk_path=apk_path,
        sha256="a" * 64,
    )


def create_evidence(analyzer_name, category):
    return Evidence(
        id=f"ev_{analyzer_name}",
        analyzer=analyzer_name,
        analyzer_version="0.1.0",
        kind="observation",
        category=category,
        summary=f"Test observation from {analyzer_name}",
        subject=EvidenceSubject(container="sample.apk"),
        origin=EvidenceOrigin(
            label="unknown",
            basis="Test evidence does not establish origin.",
            confidence=0.0,
        ),
        confidence=1.0,
        severity="informational",
    )


class MockAnalyzer(BaseAnalyzer):

    def __init__(
        self,
        analyzer_name,
        status="ok",
        evidence=None,
        error=None,
    ):
        self.analyzer_name = analyzer_name
        self.result_status = status
        self.test_evidence = evidence or []
        self.error = error
        self.was_called = False

    @property
    def name(self):
        return self.analyzer_name

    @property
    def version(self):
        return "0.1.0"

    def run(self, context):
        self.was_called = True

        if self.error:
            raise RuntimeError(self.error)

        return AnalyzerResult(
            analyzer=self.name,
            analyzer_version=self.version,
            status=self.result_status,
            evidence=self.test_evidence,
        )


# --------------------------------------------------
# Initialization tests
# --------------------------------------------------

def test_default_analyzers_are_registered():

    orchestrator = AnalysisOrchestrator()

    analyzer_names = [
        analyzer.name
        for analyzer in orchestrator.analyzers
    ]

    assert analyzer_names == [
    "manifest",
    "dex.metadata",
    "dex.behavior",
    "rust.structural",
]


def test_empty_analyzer_list_is_rejected():

    with pytest.raises(ValueError):
        AnalysisOrchestrator(analyzers=[])


# --------------------------------------------------
# Evidence aggregation tests
# --------------------------------------------------

def test_orchestrator_combines_evidence(tmp_path):

    context = create_context(tmp_path)

    manifest_evidence = create_evidence(
        "manifest",
        "sensitive_permission",
    )

    dex_evidence = create_evidence(
        "dex.metadata",
        "dex_inventory",
    )

    analyzers = [
        MockAnalyzer(
            "manifest",
            evidence=[manifest_evidence],
        ),
        MockAnalyzer(
            "dex.metadata",
            evidence=[dex_evidence],
        ),
    ]

    orchestrator = AnalysisOrchestrator(analyzers)

    report = orchestrator.run(context)

    assert report.status == "ok"
    assert len(report.analyzer_results) == 2
    assert len(report.evidence) == 2

    assert report.evidence[0].category == "sensitive_permission"
    assert report.evidence[1].category == "dex_inventory"

    assert report.analysis_id == context.analysis_id
    assert report.sha256 == context.sha256
    assert report.file_name == context.file_name


# --------------------------------------------------
# Failure isolation tests
# --------------------------------------------------

def test_one_analyzer_failure_does_not_stop_others(tmp_path):

    context = create_context(tmp_path)

    failing_analyzer = MockAnalyzer(
        "manifest",
        error="Manifest parsing failed",
    )

    successful_analyzer = MockAnalyzer(
        "dex.metadata",
        evidence=[
            create_evidence(
                "dex.metadata",
                "dex_inventory",
            )
        ],
    )

    orchestrator = AnalysisOrchestrator([
        failing_analyzer,
        successful_analyzer,
    ])

    report = orchestrator.run(context)

    assert failing_analyzer.was_called is True
    assert successful_analyzer.was_called is True

    assert report.status == "partial"

    assert report.analyzer_results[0].status == "failed"
    assert report.analyzer_results[1].status == "ok"

    assert len(report.evidence) == 1


def test_invalid_analyzer_return_type_is_handled(tmp_path):

    context = create_context(tmp_path)

    class InvalidAnalyzer(MockAnalyzer):

        def run(self, context):
            self.was_called = True
            return {"status": "ok"}

    invalid_analyzer = InvalidAnalyzer("invalid")

    successful_analyzer = MockAnalyzer("manifest")

    orchestrator = AnalysisOrchestrator([
        invalid_analyzer,
        successful_analyzer,
    ])

    report = orchestrator.run(context)

    assert report.analyzer_results[0].status == "failed"
    assert "Analyzer must return an AnalyzerResult" in (
        report.analyzer_results[0].error
    )

    assert successful_analyzer.was_called is True
    assert report.status == "partial"


# --------------------------------------------------
# Overall status tests
# --------------------------------------------------

@pytest.mark.parametrize(
    "statuses, expected",
    [
        (["ok", "ok"], "ok"),
        (["ok", "skipped"], "ok"),
        (["ok", "partial"], "partial"),
        (["ok", "failed"], "partial"),
        (["failed", "failed"], "failed"),
        (["skipped", "skipped"], "failed"),
        (["partial", "partial"], "partial"),
        (["failed", "skipped"], "failed"),
    ],
)
def test_overall_status_calculation(
    tmp_path,
    statuses,
    expected,
):

    context = create_context(tmp_path)

    analyzers = [
        MockAnalyzer(
            f"analyzer_{index}",
            status=status,
        )
        for index, status in enumerate(statuses)
    ]

    report = AnalysisOrchestrator(analyzers).run(context)

    assert report.status == expected