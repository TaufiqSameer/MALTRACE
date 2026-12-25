from pathlib import Path

import pytest

from app.analyzers import dex_analyzer
from app.analyzers.context import AnalysisContext
from app.analyzers.dex_analyzer import DexAnalyzer


def create_context(tmp_path):
    apk = tmp_path / "sample.apk"
    apk.write_bytes(b"test APK placeholder")

    return AnalysisContext(
        analysis_id="analysis_test",
        apk_path=apk,
        sha256="a" * 64,
    )


def test_successful_dex_analysis(monkeypatch, tmp_path):
    def fake_analyze_dex(apk_path):
        return {
            "dex_file_count": 1,
            "analyzed_count": 1,
            "failed_count": 0,
            "dex_files": [
                {
                    "name": "classes.dex",
                    "size_bytes": 1000,
                    "dex_version": 35,
                    "class_count": 10,
                    "method_reference_count": 25,
                    "status": "analyzed",
                    "error": None,
                }
            ],
        }

    monkeypatch.setattr(
        dex_analyzer,
        "analyze_dex",
        fake_analyze_dex,
    )

    result = DexAnalyzer().run(create_context(tmp_path))

    assert result.status == "ok"
    assert len(result.evidence) == 1
    assert result.error is None
    assert result.evidence[0].category == "dex_inventory"
    assert result.metadata["analyzed_count"] == 1


def test_partial_dex_analysis(monkeypatch, tmp_path):
    def fake_analyze_dex(apk_path):
        return {
            "dex_file_count": 2,
            "analyzed_count": 1,
            "failed_count": 1,
            "dex_files": [
                {
                    "name": "classes.dex",
                    "size_bytes": 1000,
                    "dex_version": 35,
                    "class_count": 10,
                    "method_reference_count": 25,
                    "status": "analyzed",
                    "error": None,
                },
                {
                    "name": "classes2.dex",
                    "size_bytes": None,
                    "dex_version": None,
                    "class_count": None,
                    "method_reference_count": None,
                    "status": "failed",
                    "error": "Malformed DEX",
                },
            ],
        }

    monkeypatch.setattr(
        dex_analyzer,
        "analyze_dex",
        fake_analyze_dex,
    )

    result = DexAnalyzer().run(create_context(tmp_path))

    assert result.status == "partial"
    assert len(result.evidence) == 1
    assert len(result.warnings) == 1
    assert "Malformed DEX" in result.warnings[0]


def test_all_dex_files_failed(monkeypatch, tmp_path):
    def fake_analyze_dex(apk_path):
        return {
            "dex_file_count": 1,
            "analyzed_count": 0,
            "failed_count": 1,
            "dex_files": [
                {
                    "name": "classes.dex",
                    "size_bytes": None,
                    "dex_version": None,
                    "class_count": None,
                    "method_reference_count": None,
                    "status": "failed",
                    "error": "Malformed DEX",
                }
            ],
        }

    monkeypatch.setattr(
        dex_analyzer,
        "analyze_dex",
        fake_analyze_dex,
    )

    result = DexAnalyzer().run(create_context(tmp_path))

    assert result.status == "failed"
    assert result.error is not None
    assert len(result.evidence) == 0


def test_no_dex_files_found(monkeypatch, tmp_path):
    def fake_analyze_dex(apk_path):
        return {
            "dex_file_count": 0,
            "analyzed_count": 0,
            "failed_count": 0,
            "dex_files": [],
        }

    monkeypatch.setattr(
        dex_analyzer,
        "analyze_dex",
        fake_analyze_dex,
    )

    result = DexAnalyzer().run(create_context(tmp_path))

    assert result.status == "skipped"
    assert len(result.evidence) == 0
    assert result.error is None


def test_unexpected_analysis_exception(monkeypatch, tmp_path):
    def fake_analyze_dex(apk_path):
        raise RuntimeError("DEX extraction failed")

    monkeypatch.setattr(
        dex_analyzer,
        "analyze_dex",
        fake_analyze_dex,
    )

    result = DexAnalyzer().run(create_context(tmp_path))

    assert result.status == "failed"
    assert "DEX extraction failed" in result.error