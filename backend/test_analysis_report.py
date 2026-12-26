import pytest
from pydantic import ValidationError

from app.models.analysis_report import AnalysisReport


def test_valid_analysis_report():

    report = AnalysisReport(
        analysis_id="analysis-001",
        file_name="sample.apk",
        sha256="a" * 64,
        status="ok",
        analyzer_results=[
            {
                "analyzer": "manifest",
                "analyzer_version": "0.1.0",
                "status": "ok",
            }
        ],
    )

    assert report.analysis_id == "analysis-001"
    assert report.status == "ok"
    assert len(report.analyzer_results) == 1
    assert report.evidence == []


def test_invalid_sha256_is_rejected():

    with pytest.raises(ValidationError):
        AnalysisReport(
            analysis_id="analysis-001",
            file_name="sample.apk",
            sha256="invalid-hash",
            status="ok",
            analyzer_results=[
                {
                    "analyzer": "manifest",
                    "analyzer_version": "0.1.0",
                    "status": "ok",
                }
            ],
        )


def test_invalid_status_is_rejected():

    with pytest.raises(ValidationError):
        AnalysisReport(
            analysis_id="analysis-001",
            file_name="sample.apk",
            sha256="a" * 64,
            status="suspicious",
            analyzer_results=[
                {
                    "analyzer": "manifest",
                    "analyzer_version": "0.1.0",
                    "status": "ok",
                }
            ],
        )


def test_empty_analyzer_results_are_rejected():

    with pytest.raises(ValidationError):
        AnalysisReport(
            analysis_id="analysis-001",
            file_name="sample.apk",
            sha256="a" * 64,
            status="ok",
            analyzer_results=[],
        )