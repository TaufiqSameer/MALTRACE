from pathlib import Path
from zipfile import ZipFile

from loguru import logger
logger.disable("androguard")

from androguard.core.apk import APK
from androguard.core.dex import DEX


APK_PATH = Path(
    r"C:\Users\samee\Downloads\app-release.apk"
)



def inspect_apk():

    if not APK_PATH.is_file():
        raise FileNotFoundError(APK_PATH)

    apk = APK(str(APK_PATH))
    dex_names = list(apk.get_dex_names())

    if not apk.is_valid_APK():
        raise ValueError("Invalid APK")

    with ZipFile(APK_PATH) as archive:
        entries = [
            item.filename.lower()
            for item in archive.infolist()
        ]

    # Collect defined DEX class names.
    dex_classes = set()

    for dex_name in dex_names:
        dex = DEX(apk.get_file(dex_name))

        for class_def in dex.get_classes():
            dex_classes.add(class_def.get_name().lower())

    indicators = {
        "Flutter": [
            lambda e: e.endswith("/libflutter.so"),
            lambda e: e.endswith("/libapp.so"),
            lambda e: e.startswith("assets/flutter_assets/"),
        ],

        "React Native": [
            lambda e: e.endswith("/libreactnativejni.so"),
            lambda e: e.endswith("/libhermes.so"),
            lambda e: e.endswith("index.android.bundle"),
            lambda e: e.endswith("index.bundle"),
        ],

        "Unity": [
            lambda e: e.endswith("/libunity.so"),
            lambda e: e.endswith("/libil2cpp.so"),
            lambda e: "assets/bin/data/managed/" in e,
            lambda e: e.endswith("/global-metadata.dat"),
        ],

        "Cordova": [
            lambda e: e.endswith("/cordova.js"),
            lambda e: e.startswith("assets/www/"),
        ],

        "Xamarin": [
            lambda e: e.endswith("/libmonodroid.so"),
            lambda e: e.endswith("/libmonosgen-2.0.so"),
            lambda e: e.startswith("assemblies/"),
        ],
    }

    class_indicators = {
        "React Native": ["lcom/facebook/react/"],
        "Cordova": ["lorg/apache/cordova/"],
        "Capacitor": ["lcom/getcapacitor/"],
        "Unity": ["lcom/unity3d/"],
        "Xamarin": ["lcom/xamarin/", "lmono/"],
    }

    print("\n========== APK INFORMATION ==========")
    print("Package:", apk.get_package())
    print("DEX files:", len(dex_names))
    print("Defined DEX classes:", len(dex_classes))
    print("Archive entries:", len(entries))

    print("\n========== FRAMEWORK INDICATORS ==========")

    for framework, rules in indicators.items():

        matches = [
            entry
            for entry in entries
            if any(rule(entry) for rule in rules)
        ]

        class_matches = [
            prefix
            for prefix in class_indicators.get(framework, [])
            if any(name.startswith(prefix) for name in dex_classes)
        ]

        if matches or class_matches:
            print(f"\n[{framework}]")

            for entry in matches[:10]:
                print("  Archive:", entry)

            for prefix in class_matches:
                print("  DEX namespace:", prefix)

    print("\n========== APPLICATION NAMESPACE ==========")

    package_prefix = (
        "L" + apk.get_package().replace(".", "/") + "/"
    ).lower()

    app_classes = [
        name for name in dex_classes
        if name.startswith(package_prefix)
    ]

    print("Application package:", apk.get_package())
    print("Application DEX classes:", len(app_classes))

    print("\n========== ANALYSIS NOTES ==========")
    print("Multiple framework indicators may coexist.")
    print("Missing indicators do not prove framework absence.")
    print("Framework detection is not a malware verdict.")


if __name__ == "__main__":
    inspect_apk()