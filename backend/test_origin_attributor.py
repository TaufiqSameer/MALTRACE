import pytest

from app.services.origin_attributor import OriginAttributor


@pytest.fixture
def attributor():
    return OriginAttributor(
        package_name="com.example.service_robot_new"
    )


def test_application_class(attributor):

    result = attributor.classify(
        "Lcom/example/service_robot_new/MainActivity;"
    )

    assert result.label == "app"
    assert result.confidence == 0.90
    assert "manifest_package" in result.basis


def test_generated_resource_class_is_app_code(attributor):

    result = attributor.classify(
        "Lcom/example/service_robot_new/R$drawable;"
    )

    assert result.label == "app"


def test_similar_package_name_is_not_app_code(attributor):

    result = attributor.classify(
        "Lcom/example/service_robot_newer/MainActivity;"
    )

    assert result.label == "unknown"


@pytest.mark.parametrize(
    "descriptor",
    [
        "Landroid/telephony/TelephonyManager;",
        "Ljava/lang/reflect/Method;",
        "Ljavax/crypto/Cipher;",
        "Ldalvik/system/DexClassLoader;",
    ],
)
def test_platform_classes_are_framework(attributor, descriptor):

    result = attributor.classify(descriptor)

    assert result.label == "framework"


@pytest.mark.parametrize(
    "descriptor",
    [
        "Lio/flutter/embedding/android/FlutterActivity;",
        "Lcom/facebook/react/ReactActivity;",
        "Lorg/apache/cordova/CordovaActivity;",
        "Lcom/unity3d/player/UnityPlayer;",
        "Lcom/getcapacitor/Bridge;",
    ],
)
def test_application_framework_classes(attributor, descriptor):

    result = attributor.classify(descriptor)

    assert result.label == "framework"


@pytest.mark.parametrize(
    "descriptor",
    [
        "Landroidx/core/location/LocationManagerCompat;",
        "Landroid/support/v4/app/ActivityCompat;",
        "Lkotlin/collections/CollectionsKt;",
        "Lkotlinx/coroutines/CoroutineScope;",
        "Lcom/google/android/gms/Maps;",
        "Lokhttp3/OkHttpClient;",
    ],
)
def test_known_libraries(attributor, descriptor):

    result = attributor.classify(descriptor)

    assert result.label == "known_library"


def test_unknown_namespace(attributor):

    result = attributor.classify(
        "Lrandom/vendor/internal/Helper;"
    )

    assert result.label == "unknown"
    assert result.confidence == 0.0


def test_invalid_descriptor(attributor):

    result = attributor.classify(
        "not/a/valid/descriptor"
    )

    assert result.label == "unknown"
    assert result.confidence == 0.0


def test_custom_library_prefix():

    attributor = OriginAttributor(
        package_name="com.example.app",
        known_library_prefixes=(
            "Lvendor/customlib/",
        ),
    )

    result = attributor.classify(
        "Lvendor/customlib/Helper;"
    )

    assert result.label == "known_library"