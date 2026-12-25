
from pathlib import Path

from androguard.core.apk import APK
from androguard.core.dex import DEX

from uuid import uuid4

from app.analyzers.base import BaseAnalyzer
from app.analyzers.context import AnalysisContext
from app.models.analyzer_result import AnalyzerResult
from app.models.evidence import (
    Evidence,
    EvidenceOrigin,
    EvidenceSubject,
)


def analyze_dex(apk_path: str | Path) -> dict:
    apk_path = Path(apk_path)
    if not apk_path.exists():
        raise FileNotFoundError(f"APK does not exist: {apk_path}")
    if not apk_path.is_file():
        raise ValueError("Provided path is not a file")
    if apk_path.suffix.lower() != ".apk":
        raise ValueError("Expected an APK file")
    apk = APK(str(apk_path))
    if not apk.is_valid_APK():
        raise ValueError("Invalid APK file")
    dex_names = list(apk.get_dex_names())
    dex_results = []
    for dex_name in dex_names:
        try:
            dex_bytes = apk.get_file(dex_name)
            if not dex_bytes:
                raise ValueError("DEX file is empty or unavailable")
            dex = DEX(dex_bytes)
            dex_results.append({
                "name": dex_name,
                "size_bytes": len(dex_bytes),
                "dex_version": dex.version,
                "class_count": len(dex.get_classes()),
                "method_reference_count": len(dex.get_methods()),
                "status": "analyzed",
                "error": None,
            })
        except Exception as exc:
            dex_results.append({
                "name": dex_name,
                "size_bytes": None,
                "dex_version": None,
                "class_count": None,
                "method_reference_count": None,
                "status": "failed",
                "error": str(exc),
            })
    return {
        "dex_file_count": len(dex_names),
        "analyzed_count": sum(
            item["status"] == "analyzed"
            for item in dex_results
        ),
        "failed_count": sum(
            item["status"] == "failed"
            for item in dex_results
        ),
        "dex_files": dex_results,
    }
    
class DexAnalyzer(BaseAnalyzer):
    @property
    def name(self) -> str:
        return "dex.metadata"

    @property
    def version(self) -> str:
        return "0.1.0"

    def run(self, context: AnalysisContext) -> AnalyzerResult:
        try:
            result = analyze_dex(context.apk_path)

        except Exception as exc:
            return AnalyzerResult(
                analyzer=self.name,
                analyzer_version=self.version,
                status="failed",
                error=f"{type(exc).__name__}: {exc}",
            )

        evidence = []
        warnings = []

        dex_files = result["dex_files"]

        for dex_file in dex_files:

            if dex_file["status"] != "analyzed":
                warnings.append(
                    f"{dex_file['name']}: {dex_file['error']}"
                )
                continue

            evidence.append(
                Evidence(
                    id=f"ev_{uuid4().hex}",
                    analyzer=self.name,
                    analyzer_version=self.version,
                    kind="observation",
                    category="dex_inventory",
                    summary=(
                        f"DEX file identified and parsed: "
                        f"{dex_file['name']}"
                    ),
                    subject=EvidenceSubject(
                        container=dex_file["name"]
                    ),
                    origin=EvidenceOrigin(
                        label="unknown",
                        basis="DEX metadata does not establish code ownership",
                        confidence=0.0,
                    ),
                    confidence=1.0,
                    severity="informational",
                    limitations=[
                        "DEX presence does not establish malicious behavior.",
                        "Successful parsing does not establish code execution.",
                        "This analyzer currently performs DEX metadata analysis, "
                        "not advanced API invocation analysis.",
                    ],
                    raw={
                        "dex_name": dex_file["name"],
                        "size_bytes": dex_file["size_bytes"],
                        "dex_version": dex_file["dex_version"],
                        "class_count": dex_file["class_count"],
                        "method_reference_count": (
                            dex_file["method_reference_count"]
                        ),
                    },
                )
            )

        
        dex_count = result["dex_file_count"]
        analyzed_count = result["analyzed_count"]
        failed_count = result["failed_count"]

        error = None

        if dex_count == 0:
            status = "skipped"
            warnings.append("No DEX files were found in the APK.")

        elif failed_count > 0 and analyzed_count > 0:
            status = "partial"

        elif failed_count > 0:
            status = "failed"
            error = "All discovered DEX files failed to parse."

        else:
            status = "ok"

        return AnalyzerResult(
            analyzer=self.name,
            analyzer_version=self.version,
            status=status,
            evidence=evidence,
            metadata=result,
            error=error,
            warnings=warnings,
        )
