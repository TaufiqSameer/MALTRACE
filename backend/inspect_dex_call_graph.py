from pathlib import Path

from androguard.misc import AnalyzeAPK

from app.analyzers.android_entrypoint_collector import (
    AndroidEntryPointCollector,
)
from app.services.dex_call_graph_builder import (
    DexCallGraphBuilder,
)


APK_PATH = Path(
    r"C:\Users\samee\Downloads\app-release.apk"
)


def main():
    if not APK_PATH.is_file():
        raise FileNotFoundError(APK_PATH)

    print("[1] Loading APK...")
    apk, dex_objects, dx = AnalyzeAPK(str(APK_PATH))

    print(f"Package: {apk.get_package()}")
    print(f"DEX files: {len(dex_objects)}")

    # ---------------------------------------------------------
    # Build internal DEX call graph
    # ---------------------------------------------------------

    print("\n[2] Building DEX call graph...")

    builder = DexCallGraphBuilder(
        max_methods=100_000,
        max_xrefs=500_000,
        time_limit_seconds=120.0,
    )

    build = builder.build(dx)

    print(f"Status:             {build.status}")
    print(f"Methods:            {build.methods_inspected}")
    print(f"XREFs examined:     {build.xrefs_examined}")
    print(f"Edges added:        {build.edges_added}")
    print(f"Duplicate edges:    {build.duplicate_edges}")
    print(f"Malformed XREFs:    {build.malformed_xrefs}")
    print(f"Analysis errors:    {build.analysis_errors}")
    print(f"Stop reason:        {build.stop_reason}")
    print(f"Elapsed:            {build.elapsed_seconds}s")
    print(
        f"Internal XREF extraction complete: "
        f"{build.coverage_complete}"
    )

    # ---------------------------------------------------------
    # Collect Android callback roots using the same dx object
    # ---------------------------------------------------------

    print("\n[3] Collecting Android entrypoints...")

    collector = AndroidEntryPointCollector()

    collection = collector.collect_from_analysis(
        apk,
        dx,
    )

    callback_roots = set()
    constructor_roots = set()
    missing_constructors = []

    for entry in collection.entry_points:

        for callback in entry.callbacks:
            callback_roots.add((
                callback.implementation_class,
                callback.name,
                callback.descriptor,
            ))

        constructor = (
            entry.implementation_class,
            "<init>",
            "()V",
        )

        if constructor in build.graph.nodes:
            constructor_roots.add(constructor)
        else:
            missing_constructors.append(constructor)

    roots = callback_roots | constructor_roots

    print(f"Callback roots: {len(callback_roots)}")
    print(f"Component constructor roots: {len(constructor_roots)}")

    if missing_constructors:
        print("\nConstructors not found:")
        for constructor in missing_constructors:
            print(f"  {constructor}")

    print(f"Manifest components: {len(collection.entry_points)}")
    print(f"Unique callback roots: {len(roots)}")


    print("\n[4] Running BFS traversal...")

    traversal = build.graph.traverse(
        roots,
        max_nodes=100_000,
        max_depth=100,
    )

    print(f"Reachable methods:  {len(traversal.reached_methods)}")
    print(f"Explored nodes:     {traversal.explored_nodes}")
    print(f"Missing roots:      {len(traversal.missing_roots)}")
    print(f"Traversal truncated: {traversal.truncated}")

    if traversal.missing_roots:
        print("\nMissing callback roots:")

        for root in sorted(traversal.missing_roots):
            print(f"  {root}")

    package = collection.package_name
    app_prefix = f"L{package.replace('.', '/')}/"

    app_methods = {
        method
        for method in build.graph.nodes
        if method[0].startswith(app_prefix)
    }

    reachable_app_methods = (
        app_methods & traversal.reached_methods
    )

    print("\n[5] Application method coverage")

    print(f"Application methods in graph: {len(app_methods)}")
    print(f"Reachable application methods: {len(reachable_app_methods)}")
    print("\n[6] Inspecting individual application methods")

    for method in sorted(app_methods):
        class_name, method_name, descriptor = method

        incoming_callers = [
            caller
            for caller, callees in build.graph.adjacency.items()
            if method in callees
        ]

        outgoing_callees = sorted(
            build.graph.adjacency[method]
        )

        print(f"\nMethod: {class_name}->{method_name}{descriptor}")
        print(
            f"Reachable: "
            f"{method in traversal.reached_methods}"
        )
        print(f"Incoming callers: {len(incoming_callers)}")
        print(f"Outgoing calls: {len(outgoing_callees)}")

    for caller in incoming_callers[:5]:
        print(f"  Called by: {caller}")

    for callee in outgoing_callees[:5]:
        print(f"  Calls: {callee}")

    if reachable_app_methods:
        for class_name, method_name, descriptor in sorted(
            reachable_app_methods
        )[:30]:
            print(f"  {class_name}->{method_name}{descriptor}")


    if build.warnings:
        print("\nBuilder warnings:")

        for warning in build.warnings:
            print(f"  - {warning}")

    if collection.warnings:
        print("\nEntrypoint warnings:")

        for warning in collection.warnings:
            print(f"  - {warning}")


if __name__ == "__main__":
    main()