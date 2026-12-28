from loguru import logger

logger.disable("androguard")

from androguard.misc import AnalyzeAPK


APK_PATH = r"C:\Users\samee\Downloads\app-release.apk"

MAIN_ACTIVITY = (
    "Lcom/example/service_robot_new/MainActivity;"
)


def main():

    print("Loading APK and constructing XREF graph...")

    apk, dex_objects, dx = AnalyzeAPK(APK_PATH)

    print("Manifest main activity:", apk.get_main_activity())

    methods_found = 0
    total_xrefs = 0

    for class_analysis in dx.get_classes():

        if class_analysis.is_external():
            continue

        for caller in class_analysis.get_methods():

            if caller.class_name != MAIN_ACTIVITY:
                continue

            if caller.is_external():
                continue

            methods_found += 1

            print("\n" + "=" * 60)
            print("METHOD:", caller.name)
            print("DESCRIPTOR:", caller.descriptor)

            references = caller.get_xref_to()

            print("Outgoing references:", len(references))

            for _, target, offset in references:

                total_xrefs += 1

                print("\n  Target class:", target.class_name)
                print("  Target method:", target.name)
                print("  Descriptor:", target.descriptor)
                print("  Offset:", offset)

    print("\n========== SUMMARY ==========")
    print("DEX files:", len(dex_objects))
    print("MainActivity methods found:", methods_found)
    print("Total outgoing references:", total_xrefs)


if __name__ == "__main__":
    main()