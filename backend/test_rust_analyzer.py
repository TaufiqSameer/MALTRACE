import pytest

import app.analyzers.rust_analyzer as rust_module

from app.analyzers.context import AnalysisContext
from app.analyzers.rust_analyzer import RustStructuralAnalyzer
from app.services.rust_engine import RustEngineError


def create_context(tmp_path):
    apk_path = tmp_path / "sample.apk"
    apk_path.write_bytes(b"sample")

    return AnalysisContext(
        analysis_id="test-analysis",
        apk_path=apk_path,
        sha256="a" * 64,
    )


def create_payload(entries, summary=None):
    default_summary = {
        "n_errors": 0,
        "truncated": False,
        "central_directory_verified": True,
    }

    if summary:
        default_summary.update(summary)

    return {
        "file_name": "sample.apk",
        "hashes": {},
        "overall_entropy": 7.5,
        "apk_analysis": {
            "summary": default_summary,
            "entries": entries,
        },
    }


def test_successful_structural_analysis(tmp_path, monkeypatch):
    context = create_context(tmp_path)

    payload = create_payload([
        {"name": "classes.dex", "detected_type": "Dex"},
        {"name": "lib/arm64-v8a/libapp.so", "detected_type": "ELF"},
        {"name": "assets/embedded.zip", "detected_type": "Zip"},
    ])

    monkeypatch.setattr(
        rust_module,
        "analyze_rust_apk",
        lambda path: payload,
    )

    analyzer = RustStructuralAnalyzer()
    result = analyzer.run(context)

    assert result.status == "ok"
    assert len(result.evidence) == 3

    categories = {item.category for item in result.evidence}

    assert categories == {
        "dex_container",
        "native_binary",
        "embedded_archive",
    }

    assert result.metadata == payload


def test_size_and_extension_mismatch(tmp_path, monkeypatch):
    context = create_context(tmp_path)

    payload = create_payload([
        {
            "name": "assets/suspicious.dex",
            "detected_type": "ELF",
            "size_mismatch": True,
            "extension_mismatch": True,
            "declared_size": 100,
            "actual_size": 200,
        }
    ])

    monkeypatch.setattr(
        rust_module,
        "analyze_rust_apk",
        lambda path: payload,
    )

    result = RustStructuralAnalyzer().run(context)

    categories = {item.category for item in result.evidence}

    assert result.status == "ok"
    assert "native_binary" in categories
    assert "archive_size_mismatch" in categories
    assert "file_type_extension_mismatch" in categories


def test_partial_result_when_entry_analysis_fails(tmp_path, monkeypatch):
    context = create_context(tmp_path)

    payload = create_payload(
        [
            {
                "name": "classes.dex",
                "detected_type": "Dex",
                "error": "Entry decompression failed",
            }
        ],
        summary={"n_errors": 1},
    )

    monkeypatch.setattr(
        rust_module,
        "analyze_rust_apk",
        lambda path: payload,
    )

    result = RustStructuralAnalyzer().run(context)

    assert result.status == "partial"
    assert result.warnings
    assert "Entry decompression failed" in result.warnings[0]


@pytest.mark.parametrize(
    "summary_changes",
    [
        {"truncated": True},
        {"central_directory_verified": False},
    ],
)
def test_partial_result_for_incomplete_archive(
    tmp_path, monkeypatch, summary_changes
):
    context = create_context(tmp_path)
    payload = create_payload([], summary=summary_changes)

    monkeypatch.setattr(
        rust_module,
        "analyze_rust_apk",
        lambda path: payload,
    )

    result = RustStructuralAnalyzer().run(context)

    assert result.status == "partial"
    assert result.warnings


def test_rust_engine_error(tmp_path, monkeypatch):
    context = create_context(tmp_path)

    def raise_engine_error(path):
        raise RustEngineError("Rust executable failed")

    monkeypatch.setattr(
        rust_module,
        "analyze_rust_apk",
        raise_engine_error,
    )

    result = RustStructuralAnalyzer().run(context)

    assert result.status == "failed"
    assert result.error == "Rust executable failed"


def test_invalid_rust_output(tmp_path, monkeypatch):
    context = create_context(tmp_path)

    monkeypatch.setattr(
        rust_module,
        "analyze_rust_apk",
        lambda path: {},
    )

    result = RustStructuralAnalyzer().run(context)

    assert result.status == "failed"
    assert "Invalid Rust engine output" in result.error


def test_unexpected_exception(tmp_path, monkeypatch):
    context = create_context(tmp_path)

    def raise_error(path):
        raise RuntimeError("Unexpected failure")

    monkeypatch.setattr(
        rust_module,
        "analyze_rust_apk",
        raise_error,
    )

    result = RustStructuralAnalyzer().run(context)

    assert result.status == "failed"
    assert "RuntimeError" in result.error