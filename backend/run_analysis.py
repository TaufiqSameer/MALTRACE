import hashlib
from collections import Counter
from pathlib import Path
from uuid import uuid4

from app.analyzers.context import AnalysisContext
from app.services.analysis_orchestrator import AnalysisOrchestrator


APK_PATH = Path(
    r"C:\Users\samee\Downloads\app-release.apk"
)


def calculate_sha256(path: Path) -> str:
    """Calculate the SHA-256 hash without loading the entire APK."""

    hasher = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(
            lambda: file.read(1024 * 1024), b""
        ):
            hasher.update(chunk)

    return hasher.hexdigest()


def main():

    if not APK_PATH.is_file():
        raise FileNotFoundError(
            f"APK not found: {APK_PATH}"
        )

    sha256 = calculate_sha256(APK_PATH)

    context = AnalysisContext(
        analysis_id=str(uuid4()),
        apk_path=APK_PATH,
        sha256=sha256,
    )

    print("=" * 60)
    print("MALTRACE - Android Static Analysis")
    print("=" * 60)

    report = AnalysisOrchestrator().run(context)

    print("\nAnalysis Summary")
    print("-" * 60)

    print(f"Analysis ID : {report.analysis_id}")
    print(f"File        : {report.file_name}")
    print(f"SHA-256     : {report.sha256}")
    print(f"Status      : {report.status}")

    print("\nAnalyzer Results")
    print("-" * 60)

    for result in report.analyzer_results:

        print(f"\nAnalyzer : {result.analyzer}")
        print(f"Status   : {result.status}")
        print(f"Evidence : {len(result.evidence)}")
        print(f"Warnings : {result.warnings}")
        print(f"Error    : {result.error}")

    print("\nEvidence Category Counts")
    print("-" * 60)

    categories = Counter(
        item.category for item in report.evidence
    )

    for category, count in categories.items():
        print(f"{category:35} {count}")

    print(f"\nTotal Evidence: {len(report.evidence)}")

    print("\nEvidence Details")
    print("-" * 60)

    for item in report.evidence:

        if item.subject.class_name:
            location = (
                f"{item.subject.class_name}"
                f" -> {item.subject.method or '<unknown method>'}"
            )
        else:
            location = item.subject.container or "<unknown location>"

        print(
            f"[{item.severity.upper():13}] "
            f"{item.category:30} "
            f"{location}"
        )

    print("\nAnalysis completed.")


if __name__ == "__main__":
    main()