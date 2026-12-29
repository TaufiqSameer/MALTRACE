import time
from uuid import uuid4

from androguard.misc import AnalyzeAPK

from app.analyzers.base import BaseAnalyzer
from app.analyzers.context import AnalysisContext
from app.models.analyzer_result import AnalyzerResult
from app.models.evidence import (
    Evidence,
    EvidenceOrigin,
    EvidenceSubject,
)
from app.services.origin_attributor import OriginAttributor
from app.analyzers.dex_api_catalog import find_api_rules


class DexBehaviorAnalyzer(BaseAnalyzer):
    MAX_WARNINGS = 50

    BASE_LIMITATIONS = [
        "A static API reference does not prove runtime execution.",
        "An API reference does not establish malicious intent.",
        "Runtime arguments and data flow are not analyzed.",
        "Reachability has not yet been evaluated.",
        "Code origin is attributed using namespace heuristics.",
    ]

    def __init__(
        self,
        max_methods: int = 100_000,
        max_xrefs: int = 500_000,
        max_findings: int = 20_000,
        time_limit_seconds: float = 120.0,
    ):
        limits = {
            "max_methods": max_methods,
            "max_xrefs": max_xrefs,
            "max_findings": max_findings,
        }

        for name, value in limits.items():
            if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
                raise ValueError(f"{name} must be a positive integer.")

        if time_limit_seconds <= 0:
            raise ValueError("Time limit must be positive.")

        self.max_methods = max_methods
        self.max_xrefs = max_xrefs
        self.max_findings = max_findings
        self.time_limit_seconds = time_limit_seconds

    @property
    def name(self) -> str:
        return "dex.behavior"

    @property
    def version(self) -> str:
        return "0.1.0"

    def run(self, context: AnalysisContext) -> AnalyzerResult:

        started_at = time.monotonic()

        evidence = []
        warnings = []
        warning_count = 0

        methods_inspected = 0
        classes_inspected = 0
        xrefs_examined = 0
        malformed_xrefs = 0
        duplicate_xrefs = 0

        stop_reason = None
        analysis_errors = 0

        seen_findings = set()
        package_name = None
        dex_file_count = 0

        def add_warning(message: str):
            nonlocal warning_count

            warning_count += 1

            if len(warnings) < self.MAX_WARNINGS:
                warnings.append(message)

        def time_limit_reached() -> bool:
            return (
                time.monotonic() - started_at
                >= self.time_limit_seconds
            )

        def build_metadata():
            return {
                "package_name": package_name,
                "dex_file_count": dex_file_count,
                "classes_inspected": classes_inspected,
                "methods_inspected": methods_inspected,
                "xrefs_examined": xrefs_examined,
                "matches_found": len(evidence),
                "malformed_xrefs": malformed_xrefs,
                "duplicate_xrefs": duplicate_xrefs,
                "analysis_errors": analysis_errors,
                "warning_count": warning_count,
                "stop_reason": stop_reason,
                "limits": {
                    "max_methods": self.max_methods,
                    "max_xrefs": self.max_xrefs,
                    "max_findings": self.max_findings,
                    "time_limit_seconds": self.time_limit_seconds,
                },
                "elapsed_seconds": round(
                    time.monotonic() - started_at,
                    3,
                ),
            }

        try:
            apk, dex_objects, dx = AnalyzeAPK(
                str(context.apk_path)
            )

            package_name = apk.get_package()
            dex_file_count = len(dex_objects)

            if not dex_objects:
                return AnalyzerResult(
                    analyzer=self.name,
                    analyzer_version=self.version,
                    status="skipped",
                    metadata=build_metadata(),
                    warnings=[
                        "No DEX files found in the APK."
                    ],
                )

            if not package_name:
                raise ValueError(
                    "APK package name could not be determined."
                )

            attributor = OriginAttributor(
                package_name=package_name
            )


            for class_analysis in dx.get_classes():

                if time_limit_reached():
                    stop_reason = "time_limit_reached"
                    break

                try:
                    if class_analysis.is_external():
                        continue

                    classes_inspected += 1

                    methods = class_analysis.get_methods()

                except Exception as exc:
                    analysis_errors += 1
                    add_warning(
                        f"Class analysis failed: "
                        f"{type(exc).__name__}: {exc}"
                    )
                    continue

                for caller in methods:

                    if time_limit_reached():
                        stop_reason = "time_limit_reached"
                        break

                    if methods_inspected >= self.max_methods:
                        stop_reason = "max_methods_reached"
                        break

                    try:
                        if caller.is_external():
                            continue

                        methods_inspected += 1

                        caller_class = caller.class_name
                        caller_name = caller.name
                        caller_descriptor = caller.descriptor

                        caller_origin = attributor.classify(
                            caller_class
                        )

                        outgoing_references = caller.get_xref_to()


                        for reference in outgoing_references:

                            if time_limit_reached():
                                stop_reason = "time_limit_reached"
                                break

                            if xrefs_examined >= self.max_xrefs:
                                stop_reason = "max_xrefs_reached"
                                break

                            xrefs_examined += 1

                            try:
                                (
                                    _class_analysis,
                                    target_method,
                                    instruction_offset,
                                ) = reference

                                target_class = target_method.class_name
                                target_name = target_method.name
                                target_descriptor = target_method.descriptor

                                if (
                                    not isinstance(instruction_offset, int)
                                    or isinstance(instruction_offset, bool)
                                    or instruction_offset < 0
                                ):
                                    raise ValueError(
                                        "Invalid XREF instruction offset."
                                    )

                            except Exception as exc:
                                malformed_xrefs += 1
                                analysis_errors += 1

                                add_warning(
                                    f"Malformed XREF: "
                                    f"{type(exc).__name__}: {exc}"
                                )
                                continue


                            rules = find_api_rules(
                                target_class,
                                target_name,
                            )

                            if not rules:
                                continue

                            for rule in rules:

                                deduplication_key = (
                                    caller_class,
                                    caller_name,
                                    caller_descriptor,
                                    target_class,
                                    target_name,
                                    target_descriptor,
                                    instruction_offset,
                                    rule.category,
                                )

                                if deduplication_key in seen_findings:
                                    duplicate_xrefs += 1
                                    continue

                                seen_findings.add(
                                    deduplication_key
                                )


                                item = Evidence(
                                    id=f"ev_{uuid4().hex}",
                                    analyzer=self.name,
                                    analyzer_version=self.version,
                                    kind="observation",
                                    category=rule.category,
                                    summary=(
                                        f"{rule.description} "
                                        f"Caller: {caller_class}"
                                        f"->{caller_name}."
                                    ),
                                    subject=EvidenceSubject(
                                        class_name=caller_class,
                                        method=(
                                            f"{caller_name}"
                                            f"{caller_descriptor}"
                                        ),
                                    ),
                                    origin=caller_origin,
                                    confidence=1.0,
                                    severity="informational",
                                    reachability="unknown",
                                    limitations=list(dict.fromkeys(
                                        list(rule.limitations)
                                        + self.BASE_LIMITATIONS
                                    )),
                                    raw={
                                        "api_group": rule.group,
                                        "api_description": rule.description,
                                        "caller": {
                                            "class": caller_class,
                                            "method": caller_name,
                                            "descriptor": caller_descriptor,
                                        },
                                        "target": {
                                            "class": target_class,
                                            "method": target_name,
                                            "descriptor": target_descriptor,
                                        },
                                        "instruction_offset": instruction_offset,
                                        "package_name": package_name,
                                        "match_basis": (
                                            "androguard_method_xref"
                                        ),
                                    },
                                )

                                evidence.append(item)

                                if len(evidence) >= self.max_findings:
                                    stop_reason = "max_findings_reached"
                                    break

                            if stop_reason:
                                break

                        if stop_reason:
                            break

                    except Exception as exc:
                        analysis_errors += 1

                        add_warning(
                            f"Method analysis failed: "
                            f"{type(exc).__name__}: {exc}"
                        )

                if stop_reason:
                    break

        except Exception as exc:
            return AnalyzerResult(
                analyzer=self.name,
                analyzer_version=self.version,
                status="failed",
                evidence=evidence,
                metadata=build_metadata(),
                warnings=warnings,
                error=f"{type(exc).__name__}: {exc}",
            )

        if stop_reason:
            add_warning(
                f"DEX analysis stopped because of: {stop_reason}"
            )

        if warning_count > len(warnings):
            warnings.append(
                f"{warning_count - len(warnings)} additional "
                "warnings were omitted."
            )

        status = (
            "partial"
            if stop_reason or analysis_errors
            else "ok"
        )

        return AnalyzerResult(
            analyzer=self.name,
            analyzer_version=self.version,
            status=status,
            evidence=evidence,
            metadata=build_metadata(),
            warnings=warnings,
        )