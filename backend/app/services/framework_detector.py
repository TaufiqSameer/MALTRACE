from collections.abc import Iterable
from pathlib import PurePosixPath


def detect_frameworks(
    entries: Iterable[str],
    dex_classes: Iterable[str],
    package_name: str,
) -> dict:
    paths = {
        str(entry).replace("\\", "/").lower().lstrip("./")
        for entry in entries
    }

    classes = {
        str(name).replace(".", "/").lower()
        for name in dex_classes
    }

    def has_file(filename: str) -> bool:
        return any(
            PurePosixPath(path).name == filename.lower()
            for path in paths
        )

    def has_class_prefix(prefix: str) -> bool:
        return any(
            name.startswith(prefix.lower())
            for name in classes
        )

    def has_path_prefix(prefix: str) -> bool:
        return any(
            path.startswith(prefix.lower())
            for path in paths
        )

    frameworks = []

    def add_framework(name, indicators, strong=False):
        if strong:
            frameworks.append({
                "name": name,
                "detection_strength": "strong",
                "indicators": indicators,
            })
        elif len(indicators) >= 2:
            frameworks.append({
                "name": name,
                "detection_strength": "moderate",
                "indicators": indicators,
            })

    flutter_engine = has_file("libflutter.so")
    dart_aot = has_file("libapp.so")
    flutter_assets = has_path_prefix(
        "assets/flutter_assets/"
    )

    flutter_indicators = []

    if flutter_engine:
        flutter_indicators.append("libflutter.so")

    if dart_aot:
        flutter_indicators.append("libapp.so")

    if flutter_assets:
        flutter_indicators.append("assets/flutter_assets/")

    add_framework(
        "flutter",
        flutter_indicators,
        strong=flutter_engine and (
            dart_aot or flutter_assets
        ),
    )


    rn_java = has_class_prefix("lcom/facebook/react/")
    rn_native = has_file("libreactnativejni.so")
    hermes = has_file("libhermes.so")
    js_executor = has_file("libjscexecutor.so")

    js_bundle = any(
        PurePosixPath(path).name in {
            "index.android.bundle",
            "index.bundle",
        }
        for path in paths
    )

    rn_indicators = []

    if rn_java:
        rn_indicators.append("React Native DEX classes")

    if rn_native:
        rn_indicators.append("libreactnativejni.so")

    if hermes:
        rn_indicators.append("libhermes.so")

    if js_executor:
        rn_indicators.append("libjscexecutor.so")

    if js_bundle:
        rn_indicators.append("JavaScript bundle")

    add_framework(
        "react_native",
        rn_indicators,
        strong=(
            (rn_java or rn_native)
            and (hermes or js_executor or js_bundle)
        ),
    )


    unity_runtime = has_file("libunity.so")
    il2cpp = has_file("libil2cpp.so")
    global_metadata = has_file("global-metadata.dat")

    managed_assembly = any(
        path.endswith(".dll")
        and (
            "/managed/" in path
            or "/assemblies/" in path
        )
        for path in paths
    )

    unity_indicators = []

    if unity_runtime:
        unity_indicators.append("libunity.so")

    if il2cpp:
        unity_indicators.append("libil2cpp.so")

    if global_metadata:
        unity_indicators.append("global-metadata.dat")

    if managed_assembly:
        unity_indicators.append("Managed assemblies")

    add_framework(
        "unity",
        unity_indicators,
        strong=unity_runtime and (
            il2cpp or global_metadata or managed_assembly
        ),
    )


    cordova_class = has_class_prefix(
        "lorg/apache/cordova/"
    )

    cordova_js = has_file("cordova.js")
    www_assets = has_path_prefix("assets/www/")

    cordova_indicators = []

    if cordova_class:
        cordova_indicators.append("Cordova DEX classes")

    if cordova_js:
        cordova_indicators.append("cordova.js")

    if www_assets:
        cordova_indicators.append("assets/www/")

    add_framework(
        "cordova",
        cordova_indicators,
        strong=cordova_class and cordova_js,
    )


    monodroid = has_file("libmonodroid.so")
    monosgen = has_file("libmonosgen-2.0.so")

    xamarin_class = has_class_prefix(
        "lcom/xamarin/"
    )

    assemblies = has_path_prefix("assemblies/")

    xamarin_indicators = []

    if monodroid:
        xamarin_indicators.append("libmonodroid.so")

    if monosgen:
        xamarin_indicators.append("libmonosgen-2.0.so")

    if xamarin_class:
        xamarin_indicators.append("Xamarin DEX classes")

    if assemblies:
        xamarin_indicators.append("assemblies/")

    add_framework(
        "xamarin",
        xamarin_indicators,
        strong=(
            (monodroid or monosgen)
            and (assemblies or xamarin_class)
        ),
    )


    capacitor_class = has_class_prefix(
        "lcom/getcapacitor/"
    )

    capacitor_config = has_file("capacitor.config.json")

    capacitor_indicators = []

    if capacitor_class:
        capacitor_indicators.append("Capacitor DEX classes")

    if capacitor_config:
        capacitor_indicators.append("capacitor.config.json")

    add_framework(
        "capacitor",
        capacitor_indicators,
        strong=capacitor_class and capacitor_config,
    )

    # --------------------------------------------------
    # Application DEX inventory
    # --------------------------------------------------

    package_prefix = (
        "L" + package_name.replace(".", "/") + "/"
    ).lower()

    application_classes = sorted(
        name
        for name in classes
        if name.startswith(package_prefix)
    )

    generated_classes = {
        "r",
        "buildconfig",
    }

    application_logic_classes = [
        name
        for name in application_classes
        if name.rsplit("/", 1)[-1]
        .rstrip(";").split("$")[0]
        not in generated_classes
    ]

    return {
        "package_name": package_name,
        "framework_detection_status": (
            "identified" if frameworks
            else "no_known_framework_identified"
        ),
        "frameworks": frameworks,
        "dex_inventory": {
            "defined_class_count": len(classes),
            "application_class_count": len(application_classes),
            "application_logic_class_count": len(
                application_logic_classes
            ),
        },
        "limitations": [
            "Framework detection relies on known structural indicators.",
            "Missing indicators do not prove framework absence.",
            "Multiple frameworks may coexist.",
            "Framework identification does not establish malicious intent.",
        ],
    }