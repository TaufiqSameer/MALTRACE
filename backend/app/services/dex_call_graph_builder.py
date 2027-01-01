from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any
from app.analyzers.android_entrypoint_catalog import (
    normalize_descriptor,
)

from app.services.dex_call_graph import (
    DexCallGraph,
    MethodKey,
)


@dataclass(frozen=True)
class GraphBuildResult:
    graph: DexCallGraph
    status: str
    methods_inspected: int
    xrefs_examined: int
    edges_added: int
    duplicate_edges: int
    malformed_xrefs: int
    analysis_errors: int
    stop_reason: str | None
    warnings: tuple[str, ...]
    elapsed_seconds: float

    @property
    def coverage_complete(self) -> bool:
        return (
            self.status == "ok"
            and self.stop_reason is None
            and self.analysis_errors == 0
        )


class DexCallGraphBuilder:

    MAX_WARNINGS = 50

    def __init__(
        self,
        max_methods: int = 100_000,
        max_xrefs: int = 500_000,
        time_limit_seconds: float = 120.0,
    ):
        for name, value in (
            ("max_methods", max_methods),
            ("max_xrefs", max_xrefs),
        ):
            if (
                not isinstance(value, int)
                or isinstance(value, bool)
                or value <= 0
            ):
                raise ValueError(
                    f"{name} must be a positive integer"
                )

        if (
            isinstance(time_limit_seconds, bool)
            or not isinstance(time_limit_seconds, (int, float))
            or time_limit_seconds <= 0
        ):
            raise ValueError(
                "time_limit_seconds must be positive"
            )

        self.max_methods = max_methods
        self.max_xrefs = max_xrefs
        self.time_limit_seconds = float(time_limit_seconds)

    @staticmethod
    def _method_key(method: Any) -> MethodKey:
        """Extract a canonical method identity from Androguard."""

        class_name = method.class_name
        method_name = method.name
        descriptor = method.descriptor

        if not all(
            isinstance(value, str) and value
            for value in (class_name, method_name, descriptor)
        ):
            raise ValueError("Invalid method identity")

        descriptor = normalize_descriptor(descriptor)

        return (
            class_name,
            method_name,
            descriptor,
        )

    def build(self, dx: Any) -> GraphBuildResult:
        started_at = time.monotonic()

        graph = DexCallGraph()

        method_entries: list[tuple[MethodKey, Any]] = []

        methods_inspected = 0
        xrefs_examined = 0
        edges_added = 0
        duplicate_edges = 0
        malformed_xrefs = 0
        analysis_errors = 0

        warnings: list[str] = []
        warning_count = 0
        stop_reason = None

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

        def stop(reason: str):
            nonlocal stop_reason

            if stop_reason is None:
                stop_reason = reason

        try:
            for class_analysis in dx.get_classes():

                if time_limit_reached():
                    stop("time_limit_reached")
                    break

                try:
                    if class_analysis.is_external():
                        continue

                    methods = class_analysis.get_methods()

                except Exception as exc:
                    analysis_errors += 1
                    add_warning(
                        f"Class inspection failed: "
                        f"{type(exc).__name__}: {exc}"
                    )
                    continue

                for method_analysis in methods:

                    if time_limit_reached():
                        stop("time_limit_reached")
                        break

                    try:
                        if method_analysis.is_external():
                            continue

                        key = self._method_key(method_analysis)

                        if len(graph.nodes) >= self.max_methods:
                            stop("max_methods_reached")
                            break

                        if key in graph.nodes:
                            continue

                        graph.add_node(key)
                        method_entries.append(
                            (key, method_analysis)
                        )
                        methods_inspected += 1

                    except Exception as exc:
                        analysis_errors += 1
                        add_warning(
                            f"Method registration failed: "
                            f"{type(exc).__name__}: {exc}"
                        )

                if stop_reason:
                    break

        except Exception as exc:
            analysis_errors += 1
            add_warning(
                f"DEX class iteration failed: "
                f"{type(exc).__name__}: {exc}"
            )


        for caller_key, caller in method_entries:

            if time_limit_reached():
                stop("time_limit_reached")
                break

            try:
                outgoing_references = caller.get_xref_to()

            except Exception as exc:
                analysis_errors += 1
                add_warning(
                    f"XREF retrieval failed for {caller_key}: "
                    f"{type(exc).__name__}: {exc}"
                )
                continue

            try:
                for reference in outgoing_references:

                    if time_limit_reached():
                        stop("time_limit_reached")
                        break

                    if xrefs_examined >= self.max_xrefs:
                        stop("max_xrefs_reached")
                        break

                    xrefs_examined += 1

                    try:
                        (
                            _target_class_analysis,
                            target_method,
                            _instruction_offset,
                        ) = reference

                        callee_key = self._method_key(
                            target_method
                        )

                    except Exception as exc:
                        malformed_xrefs += 1
                        analysis_errors += 1

                        add_warning(
                            f"Malformed XREF: "
                            f"{type(exc).__name__}: {exc}"
                        )
                        continue

                    if callee_key not in graph.nodes:
                        continue

                    if callee_key in graph.adjacency[caller_key]:
                        duplicate_edges += 1
                        continue

                    if graph.add_edge(caller_key, callee_key):
                        edges_added += 1

            except Exception as exc:
                analysis_errors += 1
                add_warning(
                    f"XREF iteration failed for {caller_key}: "
                    f"{type(exc).__name__}: {exc}"
                )

            if stop_reason:
                break


        if stop_reason or analysis_errors:
            status = "partial"
        else:
            status = "ok"

        if warning_count > len(warnings):
            warnings.append(
                f"{warning_count - len(warnings)} additional "
                "warnings were omitted."
            )

        return GraphBuildResult(
            graph=graph,
            status=status,
            methods_inspected=methods_inspected,
            xrefs_examined=xrefs_examined,
            edges_added=edges_added,
            duplicate_edges=duplicate_edges,
            malformed_xrefs=malformed_xrefs,
            analysis_errors=analysis_errors,
            stop_reason=stop_reason,
            warnings=tuple(warnings),
            elapsed_seconds=round(
                time.monotonic() - started_at,
                3,
            ),
        )