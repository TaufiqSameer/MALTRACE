from collections import Counter, defaultdict
from pathlib import Path

from loguru import logger
logger.disable("androguard")

from androguard.core.apk import APK
from androguard.core.dex import DEX

from app.services.origin_attributor import OriginAttributor


APK_PATH = Path(
    r"C:\Users\samee\Downloads\app-release.apk"
)


def main():

    apk = APK(str(APK_PATH))

    if not apk.is_valid_APK():
        raise ValueError("Invalid APK")

    attributor = OriginAttributor(
        package_name=apk.get_package()
    )

    class_names = set()

    dex_names = list(apk.get_dex_names())

    for dex_name in dex_names:

        dex = DEX(apk.get_file(dex_name))

        for class_def in dex.get_classes():
            class_names.add(class_def.get_name())

    origin_counts = Counter()
    origin_samples = defaultdict(list)
    unknown_namespaces = Counter()

    for class_name in sorted(class_names):

        origin = attributor.classify(class_name)

        origin_counts[origin.label] += 1

        if len(origin_samples[origin.label]) < 5:
            origin_samples[origin.label].append({
                "class": class_name,
                "basis": origin.basis,
                "confidence": origin.confidence,
            })

        if origin.label == "unknown":

            namespace = (
                class_name[1:-1].split("/")
            )

            namespace_key = "/".join(
                namespace[:2]
            )

            unknown_namespaces[namespace_key] += 1

    total = len(class_names)

    print("\n========== ORIGIN DISTRIBUTION ==========")
    print("APK package:", apk.get_package())
    print("DEX files:", len(dex_names))
    print("Total defined classes:", total)

    for label in (
        "app",
        "known_library",
        "framework",
        "unknown",
    ):

        count = origin_counts[label]

        percentage = (
            count / total * 100
            if total else 0
        )

        print(
            f"{label:20} "
            f"{count:5} "
            f"({percentage:.2f}%)"
        )

    print("\n========== ORIGIN SAMPLES ==========")

    for label, records in origin_samples.items():

        print(f"\n[{label}]")

        for record in records:
            print("Class:", record["class"])
            print("Basis:", record["basis"])
            print("Confidence:", record["confidence"])

    print("\n========== TOP UNKNOWN NAMESPACES ==========")

    for namespace, count in unknown_namespaces.most_common(20):
        print(f"{namespace}: {count}")

    print("\nAnalysis completed.")


if __name__ == "__main__":
    main()