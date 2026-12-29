from app.analyzers.base import BaseAnalyzer
from app.analyzers.context import AnalysisContext

from app.analyzers.manifest_analyzer import ManifestAnalyzer
from app.analyzers.dex_analyzer import DexAnalyzer
from app.analyzers.rust_analyzer import RustStructuralAnalyzer

from app.models.analysis_report import AnalysisReport
from app.models.analyzer_result import AnalyzerResult
from app.analyzers.dex_behavior_analyzer import DexBehaviorAnalyzer

class AnalysisOrchestrator:

    def __init__(
        self,
        analyzers: list[BaseAnalyzer] | None = None,
    ):

        if analyzers is None:
            analyzers = [
                ManifestAnalyzer(),
                DexAnalyzer(),
                DexBehaviorAnalyzer(),
                RustStructuralAnalyzer(),
            ]

        if not analyzers:
            raise ValueError(
                "At least one analyzer must be configured."
            )

        self.analyzers = analyzers

    def _run_analyzer(
        self,
        analyzer: BaseAnalyzer,
        context: AnalysisContext,
    ) -> AnalyzerResult:

        try:
            result = analyzer.run(context)

            if not isinstance(result, AnalyzerResult):
                raise TypeError(
                    "Analyzer must return an AnalyzerResult."
                )

            return result

        except Exception as exc:

            return AnalyzerResult(
                analyzer=analyzer.name,
                analyzer_version=analyzer.version,
                status="failed",
                error=f"{type(exc).__name__}: {exc}",
            )

    @staticmethod
    def _determine_status(
        results: list[AnalyzerResult],
    ) -> str:

        statuses = [result.status for result in results]

        if not any(
            status in {"ok", "partial"}
            for status in statuses
        ):
            return "failed"


        if any(
            status in {"failed", "partial"}
            for status in statuses
        ):
            return "partial"

        return "ok"

    def run(
        self,
        context: AnalysisContext,
    ) -> AnalysisReport:

        analyzer_results = []

        for analyzer in self.analyzers:

            result = self._run_analyzer(
                analyzer,
                context,
            )

            analyzer_results.append(result)

        combined_evidence = [
            evidence
            for result in analyzer_results
            for evidence in result.evidence
        ]

        overall_status = self._determine_status(
            analyzer_results
        )

        return AnalysisReport(
            analysis_id=context.analysis_id,
            file_name=context.file_name,
            sha256=context.sha256,
            status=overall_status,
            analyzer_results=analyzer_results,
            evidence=combined_evidence,
        )