from pathlib import Path

from app.analyzers.android_entrypoint_collector import (
    AndroidEntryPointCollector,
)

APK_PATH = Path(r"C:\Users\samee\Downloads\app-release.apk")


def main():
    if not APK_PATH.is_file():
        raise FileNotFoundError(APK_PATH)

    collector = AndroidEntryPointCollector()
    result = collector.collect(str(APK_PATH))

    print(f"Package: {result.package_name}")
    print(f"Entrypoints found: {len(result.entry_points)}")

    for index, entry in enumerate(result.entry_points, start=1):
        print(f"\n{'=' * 65}")
        print(f"[{index}] {entry.component_type.upper()}")
        print(f"Declared name:       {entry.declared_name}")
        print(f"Implementation:      {entry.implementation_class}")
        print(
    f"Component origin:    {entry.component_origin.label} "
    f"(confidence={entry.component_origin.confidence:.2f})"
)
        print(f"Origin basis:        {entry.component_origin.basis}")
        print(f"Exported:            {entry.exported}")
        print(f"Intent filter:       {entry.has_intent_filter}")
        print(f"Permission:          {entry.permission}")
        print(f"Hierarchy status:    {entry.hierarchy_status}")
        print(f"Unresolved class:    {entry.unresolved_superclass}")

        print(f"Callbacks ({len(entry.callbacks)}):")
        for callback in entry.callbacks:
            print(
                f"  - {callback.name}{callback.descriptor}\n"
                f"    Class: {callback.implementation_class}\n"
                f"    Inheritance depth: {callback.inheritance_depth}"
            )
            print(
    f"    Callback origin: {callback.callback_origin.label} "
    f"(confidence={callback.callback_origin.confidence:.2f})"
)
            print(f"    Origin basis: {callback.callback_origin.basis}")

    if result.warnings:
        print("\nWarnings:")
        for warning in result.warnings:
            print(f"  - {warning}")


if __name__ == "__main__":
    main()