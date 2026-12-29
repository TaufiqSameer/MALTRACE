import hashlib
from collections import Counter
from pathlib import Path
from uuid import uuid4

from app.analyzers.context import AnalysisContext
from app.analyzers.dex_behavior_analyzer import DexBehaviorAnalyzer


APK_PATH = Path(
    r"C:\Users\samee\Downloads\app-release.apk"
)


def calculate_sha256(path: Path) -> str:
    hasher = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(
            lambda: file.read(1024 * 1024), b""
        ):
            hasher.update(chunk)

    return hasher.hexdigest()


def main():

    if not APK_PATH.is_file():
        raise FileNotFoundError(APK_PATH)

    context = AnalysisContext(
        analysis_id=str(uuid4()),
        apk_path=APK_PATH,
        sha256=calculate_sha256(APK_PATH),
    )

    print("=" * 60)
    print("MALTRACE - DEX Behaviour Analysis")
    print("=" * 60)

    analyzer = DexBehaviorAnalyzer()

    result = analyzer.run(context)

    print("\n========== ANALYZER SUMMARY ==========")

    print("Analyzer:", result.analyzer)
    print("Version:", result.analyzer_version)
    print("Status:", result.status)
    print("Evidence count:", len(result.evidence))
    print("Error:", result.error)
    print("Warnings:", result.warnings)

    print("\n========== ANALYSIS METADATA ==========")

    for key, value in result.metadata.items():
        print(f"{key}: {value}")

    print("\n========== EVIDENCE CATEGORIES ==========")

    categories = Counter(
        item.category
        for item in result.evidence
    )

    for category, count in categories.items():
        print(f"{category:30} {count}")

    print("\n========== ORIGIN DISTRIBUTION ==========")

    origins = Counter(
        item.origin.label
        for item in result.evidence
    )

    for origin in (
        "app",
        "known_library",
        "framework",
        "unknown",
    ):
        print(f"{origin:20} {origins[origin]}")

    print("\n========== EVIDENCE SAMPLES ==========")

    for item in result.evidence[:15]:

        print("\n" + "-" * 50)

        print("ID:", item.id)
        print("Category:", item.category)
        print("Severity:", item.severity)

        print("Caller class:", item.subject.class_name)
        print("Caller method:", item.subject.method)

        print("Origin:", item.origin.label)
        print("Origin basis:", item.origin.basis)
        print("Origin confidence:", item.origin.confidence)

        print("Reachability:", item.reachability)

        print("Target:", item.raw.get("target"))
        print(
            "Instruction offset:",
            item.raw.get("instruction_offset"),
        )

        print("Limitations:", item.limitations)

    print("\n========== COMPLETION ==========")
    print("DEX Behaviour Analysis completed.")


if __name__ == "__main__":
    main()