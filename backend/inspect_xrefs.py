from loguru import logger

logger.disable("androguard")

from androguard.misc import AnalyzeAPK


APK_PATH = r"C:\Users\samee\Downloads\app-release.apk"


def main():
    print("Loading APK and generating XREFs...")

    apk, dex_objects, dx = AnalyzeAPK(APK_PATH)

    print("\n========== APK INFORMATION ==========")
    print("Package:", apk.get_package())
    print("DEX files:", len(dex_objects))
    print("Analysis classes:", len(dx.get_classes()))

    total_methods = 0
    total_xrefs = 0
    framework_api_xrefs = 0

    samples = []

    framework_prefixes = (
        "Landroid/",
        "Ljava/",
        "Ljavax/",
        "Ldalvik/",
    )

    for class_analysis in dx.get_classes():

        # Ignore classes that are not defined in the APK DEX files.
        if class_analysis.is_external():
            continue

        for caller in class_analysis.get_methods():

            if caller.is_external():
                continue

            total_methods += 1

            for _, target_method, offset in caller.get_xref_to():

                total_xrefs += 1

                target_class = target_method.class_name

                if target_class.startswith(framework_prefixes):
                    framework_api_xrefs += 1

                    if len(samples) < 15:
                        samples.append({
                            "caller_class": caller.class_name,
                            "caller_method": caller.name,
                            "target_class": target_class,
                            "target_method": target_method.name,
                            "target_descriptor": target_method.descriptor,
                            "offset": offset,
                        })

    print("\n========== XREF SUMMARY ==========")
    print("Internal methods inspected:", total_methods)
    print("Total method references:", total_xrefs)
    print("Framework API references:", framework_api_xrefs)

    print("\n========== XREF SAMPLES ==========")

    for item in samples:
        print("\n------------------------------")
        for key, value in item.items():
            print(f"{key}: {value}")


if __name__ == "__main__":
    main()