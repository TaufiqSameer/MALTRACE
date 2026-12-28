from app.services.framework_detector import detect_frameworks


def test_detect_flutter():

    result = detect_frameworks(
        entries=[
            "lib/arm64-v8a/libflutter.so",
            "lib/arm64-v8a/libapp.so",
            "assets/flutter_assets/assetmanifest.bin",
        ],
        dex_classes=[
            "Lcom/example/app/MainActivity;",
        ],
        package_name="com.example.app",
    )

    assert result["framework_detection_status"] == "identified"
    assert result["frameworks"][0]["name"] == "flutter"
    assert result["frameworks"][0]["detection_strength"] == "strong"


def test_detect_react_native():

    result = detect_frameworks(
        entries=[
            "lib/arm64-v8a/libreactnativejni.so",
            "lib/arm64-v8a/libhermes.so",
            "assets/index.android.bundle",
        ],
        dex_classes=[
            "Lcom/facebook/react/ReactActivity;",
        ],
        package_name="com.example.app",
    )

    names = {
        item["name"]
        for item in result["frameworks"]
    }

    assert "react_native" in names


def test_detect_unity():

    result = detect_frameworks(
        entries=[
            "lib/arm64-v8a/libunity.so",
            "lib/arm64-v8a/libil2cpp.so",
            "assets/bin/Data/global-metadata.dat",
        ],
        dex_classes=[],
        package_name="com.example.app",
    )

    names = {
        item["name"]
        for item in result["frameworks"]
    }

    assert "unity" in names


def test_multiple_frameworks_can_be_detected():

    result = detect_frameworks(
        entries=[
            "lib/arm64-v8a/libflutter.so",
            "lib/arm64-v8a/libapp.so",
            "lib/arm64-v8a/libunity.so",
            "lib/arm64-v8a/libil2cpp.so",
        ],
        dex_classes=[],
        package_name="com.example.app",
    )

    names = {
        item["name"]
        for item in result["frameworks"]
    }

    assert "flutter" in names
    assert "unity" in names


def test_unknown_framework_is_not_forced():

    result = detect_frameworks(
        entries=[
            "classes.dex",
            "resources.arsc",
        ],
        dex_classes=[
            "Lcom/example/app/MainActivity;",
        ],
        package_name="com.example.app",
    )

    assert result["frameworks"] == []
    assert (
        result["framework_detection_status"]
        == "no_known_framework_identified"
    )


def test_generated_resource_classes_are_not_app_logic():

    result = detect_frameworks(
        entries=[],
        dex_classes=[
            "Lcom/example/app/R;",
            "Lcom/example/app/R$drawable;",
            "Lcom/example/app/BuildConfig;",
            "Lcom/example/app/MainActivity;",
        ],
        package_name="com.example.app",
    )

    assert result["dex_inventory"]["application_class_count"] == 4
    assert result["dex_inventory"]["application_logic_class_count"] == 1