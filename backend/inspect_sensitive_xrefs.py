from collections import Counter, defaultdict

from loguru import logger
logger.disable("androguard")

from androguard.misc import AnalyzeAPK

from app.services.origin_attributor import OriginAttributor


APK_PATH = r"C:\Users\samee\Downloads\app-release.apk"


API_RULES = {
    "SMS": {
        "Landroid/telephony/SmsManager;": {
            "sendTextMessage",
            "sendMultipartTextMessage",
        },
    },

    "Telephony": {
        "Landroid/telephony/TelephonyManager;": {
            "getDeviceId",
            "getImei",
            "getSubscriberId",
        },
    },

    "Location": {
        "Landroid/location/LocationManager;": {
            "getLastKnownLocation",
            "getCurrentLocation",
            "requestLocationUpdates",
        },
    },

    "Dynamic Code Loading": {
        "Ldalvik/system/DexClassLoader;": {"<init>"},
        "Ldalvik/system/PathClassLoader;": {"<init>"},
        "Ldalvik/system/InMemoryDexClassLoader;": {"<init>"},
        "Ljava/lang/ClassLoader;": {"loadClass"},
        "Ljava/lang/System;": {"load", "loadLibrary"},
    },

    "Reflection": {
        "Ljava/lang/reflect/Method;": {"invoke"},
        "Ljava/lang/reflect/Constructor;": {"newInstance"},
        "Ljava/lang/Class;": {
            "forName",
            "getMethod",
            "getDeclaredMethod",
        },
    },

    "Process Execution": {
        "Ljava/lang/Runtime;": {"exec"},
        "Ljava/lang/ProcessBuilder;": {"start"},
    },
}


def main():

    print("Loading APK and generating XREFs...")

    apk, dex_objects, dx = AnalyzeAPK(APK_PATH)

    attributor = OriginAttributor(
        package_name=apk.get_package()
    )

    findings = defaultdict(list)

    total_methods = 0
    total_references = 0

    for class_analysis in dx.get_classes():

        if class_analysis.is_external():
            continue

        for caller in class_analysis.get_methods():

            if caller.is_external():
                continue

            total_methods += 1

            for _, target_method, offset in caller.get_xref_to():

                total_references += 1

                target_class = target_method.class_name
                target_name = target_method.name

                caller_origin = attributor.classify(
                    caller.class_name
                )

                for category, rules in API_RULES.items():

                    expected_methods = rules.get(target_class)

                    if not expected_methods:
                        continue

                    if target_name not in expected_methods:
                        continue

                    findings[category].append({
                        "caller_class": caller.class_name,
                        "caller_method": caller.name,
                        "caller_descriptor": caller.descriptor,
                        "target_class": target_class,
                        "target_method": target_name,
                        "target_descriptor": target_method.descriptor,
                        "offset": offset,
                        "origin": caller_origin.label,
                        "origin_basis": caller_origin.basis,
                        "origin_confidence": caller_origin.confidence,
                    })

    print("\n========== ANALYSIS SUMMARY ==========")

    print("Package:", apk.get_package())
    print("DEX files:", len(dex_objects))
    print("Internal methods:", total_methods)
    print("Method references examined:", total_references)

    total_matches = sum(
        len(records)
        for records in findings.values()
    )

    print("Sensitive API references:", total_matches)

    overall_origins = Counter()

    print("\n========== ORIGIN DISTRIBUTION ==========")

    for category in API_RULES:

        records = findings[category]

        origins = Counter(
            record["origin"]
            for record in records
        )

        overall_origins.update(origins)

        unique_callers = {
            (
                record["caller_class"],
                record["caller_method"],
                record["caller_descriptor"],
            )
            for record in records
        }

        print(f"\n[{category}]")
        print("References:", len(records))
        print("Unique caller methods:", len(unique_callers))

        for origin in (
            "app",
            "known_library",
            "framework",
            "unknown",
        ):
            print(
                f"{origin:18}: {origins[origin]}"
            )

        print("\nExamples:")

        for record in records[:3]:

            print(
                f"  {record['caller_class']}"
                f" -> {record['target_method']}"
            )

            print(
                f"     Origin: {record['origin']}"
                f" ({record['origin_confidence']:.2f})"
            )

    print("\n========== OVERALL ORIGIN SUMMARY ==========")

    for origin in (
        "app",
        "known_library",
        "framework",
        "unknown",
    ):
        print(
            f"{origin:18}: {overall_origins[origin]}"
        )

    print("\nDiagnostic completed.")


if __name__ == "__main__":
    main()