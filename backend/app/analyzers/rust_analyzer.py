from uuid import uuid4

from app.analyzers.base import BaseAnalyzer
from app.analyzers.context import AnalysisContext
from app.models.analyzer_result import AnalyzerResult
from app.models.evidence import (
    Evidence,
    EvidenceOrigin,
    EvidenceSubject,
)
from collections import Counter
from app.services.rust_engine import (
    analyze_apk as analyze_rust_apk,
    RustEngineError,
)

class RustStructuralAnalyzer(BaseAnalyzer):
    TYPE_CATEGORIES = {
        "DEX": "dex_container",
        "ELF": "native_binary",
        "ZIP": "embedded_archive",
    }

    @property
    def name(self) -> str:
        return "rust.structural"

    @property
    def version(self) -> str:
        return "0.1.0"

    def run(self, context: AnalysisContext) -> AnalyzerResult:
        try:
            result = analyze_rust_apk(context.apk_path)

        except RustEngineError as exc:
            return AnalyzerResult(
                analyzer=self.name,
                analyzer_version=self.version,
                status="failed",
                error=str(exc),
            )

        except Exception as exc:
            return AnalyzerResult(
                analyzer=self.name,
                analyzer_version=self.version,
                status="failed",
                error=f"{type(exc).__name__}: {exc}",
            )

        try:
            apk_analysis = result["apk_analysis"]
            summary = apk_analysis["summary"]
            entries = apk_analysis["entries"]

            if not isinstance(summary, dict):
                raise TypeError("Rust summary must be a dictionary.")

            if not isinstance(entries, list):
                raise TypeError("Rust entries must be a list.")

        except (KeyError, TypeError) as exc:
            return AnalyzerResult(
                analyzer=self.name,
                analyzer_version=self.version,
                status="failed",
                error=f"Invalid Rust engine output: {exc}",
            )

        evidence = []
        warnings = []

        for entry in entries:
            if not isinstance(entry, dict):
                warnings.append("Rust engine returned an invalid entry.")
                continue

            name = entry.get("name") or "<unnamed entry>"

            detected_type = entry.get("detected_type")

            if detected_type:
                normalized_type = str(detected_type).upper()

                category = self.TYPE_CATEGORIES.get(
                    normalized_type
                )

                if category:
                    evidence.append(
                        Evidence(
                            id=f"ev_{uuid4().hex}",
                            analyzer=self.name,
                            analyzer_version=self.version,
                            kind="observation",
                            category=category,
                            summary=(
                                f"{detected_type} content identified "
                                f"in APK entry: {name}"
                            ),
                            subject=EvidenceSubject(
                                container=name
                            ),
                            origin=EvidenceOrigin(
                                label="unknown",
                                basis=(
                                    "Archive entry does not establish "
                                    "code ownership."
                                ),
                                confidence=0.0,
                            ),
                            confidence=1.0,
                            severity="informational",
                            limitations=[
                                "File type identification does not "
                                "establish code execution.",
                                "File presence does not establish "
                                "malicious intent.",
                            ],
                            raw={
                                "detected_type": detected_type,
                                "sha256": entry.get("sha256"),
                                "actual_size": entry.get("actual_size"),
                            },
                        )
                    )

            if entry.get("size_mismatch") is True:
                evidence.append(
                    Evidence(
                        id=f"ev_{uuid4().hex}",
                        analyzer=self.name,
                        analyzer_version=self.version,
                        kind="observation",
                        category="archive_size_mismatch",
                        summary=(
                            f"Declared and actual sizes differ "
                            f"for archive entry: {name}"
                        ),
                        subject=EvidenceSubject(
                            container=name
                        ),
                        origin=EvidenceOrigin(
                            label="unknown",
                            basis="Archive metadata does not establish origin.",
                            confidence=0.0,
                        ),
                        confidence=1.0,
                        severity="low",
                        limitations=[
                            "A size mismatch does not independently "
                            "establish malicious behavior."
                        ],
                        raw={
                            "declared_size": entry.get("declared_size"),
                            "actual_size": entry.get("actual_size"),
                        },
                    )
                )

            if entry.get("extension_mismatch") is True:
                evidence.append(
                    Evidence(
                        id=f"ev_{uuid4().hex}",
                        analyzer=self.name,
                        analyzer_version=self.version,
                        kind="observation",
                        category="file_type_extension_mismatch",
                        summary=(
                            f"Detected file type does not match "
                            f"the extension of: {name}"
                        ),
                        subject=EvidenceSubject(
                            container=name
                        ),
                        origin=EvidenceOrigin(
                            label="unknown",
                            basis="Archive metadata does not establish origin.",
                            confidence=0.0,
                        ),
                        confidence=1.0,
                        severity="low",
                        limitations=[
                            "An extension mismatch may be intentional "
                            "and does not prove malicious behavior."
                        ],
                        raw={
                            "detected_type": entry.get("detected_type"),
                            "entry_name": name,
                        },
                    )
                )

            if entry.get("error"):
                warnings.append(
                    f"{name}: {entry['error']}"
                )

        has_errors = (
            summary.get("n_errors", 0) > 0
            or any(entry.get("error") for entry in entries
                   if isinstance(entry, dict))
        )
        is_truncated = summary.get("truncated", False)
        directory_unverified = (
            summary.get("central_directory_verified") is False
        )
        if has_errors:
            warnings.append("One or more archive entries could not be analyzed.")
        if is_truncated:
            warnings.append("Archive analysis was truncated.")
        if directory_unverified:
            warnings.append(
                "Central directory verification was incomplete."
            )
        status = (
            "partial"
            if has_errors or is_truncated or directory_unverified
            else "ok"
        )
        print("\nEvidence category counts:")
        print(Counter(item.category for item in evidence))

        print("\nAll evidence:")
        for item in evidence:
            print(
                f"{item.category:30} "
                f"{item.subject.container}"
            )
        return AnalyzerResult(
            analyzer=self.name,
            analyzer_version=self.version,
            status=status,
            evidence=evidence,
            metadata=result,
            warnings=warnings,
        )
        
