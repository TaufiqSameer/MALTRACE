from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ApiRule:
    category: str
    group: str
    target_class: str
    methods: frozenset[str]
    description: str
    limitations: tuple[str, ...]


COMMON_LIMITATIONS = (
    "An API reference does not prove that the method executes.",
    "A method reference does not establish malicious intent.",
    "The analyzer does not inspect runtime arguments or data flow.",
    "Reachability must be evaluated separately.",
)


API_CATALOG = (
    ApiRule(
        category="sensitive_api_reference",
        group="sms",
        target_class="Landroid/telephony/SmsManager;",
        methods=frozenset({
            "sendTextMessage",
            "sendMultipartTextMessage",
            "sendDataMessage",
        }),
        description="SMS sending API reference.",
        limitations=COMMON_LIMITATIONS,
    ),

    ApiRule(
        category="sensitive_api_reference",
        group="telephony",
        target_class="Landroid/telephony/TelephonyManager;",
        methods=frozenset({
            "getDeviceId",
            "getImei",
            "getMeid",
            "getSubscriberId",
            "getSimSerialNumber",
            "getLine1Number",
        }),
        description="Device or subscriber information API reference.",
        limitations=COMMON_LIMITATIONS,
    ),

    ApiRule(
        category="sensitive_api_reference",
        group="location",
        target_class="Landroid/location/LocationManager;",
        methods=frozenset({
            "getLastKnownLocation",
            "getCurrentLocation",
            "requestLocationUpdates",
            "requestSingleUpdate",
        }),
        description="Location access API reference.",
        limitations=COMMON_LIMITATIONS,
    ),

    ApiRule(
        category="sensitive_api_reference",
        group="location",
        target_class="Lcom/google/android/gms/location/FusedLocationProviderClient;",
        methods=frozenset({
            "getLastLocation",
            "getCurrentLocation",
            "requestLocationUpdates",
        }),
        description="Google Play Services location API reference.",
        limitations=COMMON_LIMITATIONS,
    ),

    ApiRule(
        category="dynamic_code_loading",
        group="dex_class_loading",
        target_class="Ldalvik/system/DexClassLoader;",
        methods=frozenset({"<init>"}),
        description="DexClassLoader constructor reference.",
        limitations=COMMON_LIMITATIONS,
    ),

    ApiRule(
        category="dynamic_code_loading",
        group="dex_class_loading",
        target_class="Ldalvik/system/PathClassLoader;",
        methods=frozenset({"<init>"}),
        description="PathClassLoader constructor reference.",
        limitations=COMMON_LIMITATIONS,
    ),

    ApiRule(
        category="dynamic_code_loading",
        group="dex_class_loading",
        target_class="Ldalvik/system/InMemoryDexClassLoader;",
        methods=frozenset({"<init>"}),
        description="InMemoryDexClassLoader constructor reference.",
        limitations=COMMON_LIMITATIONS,
    ),

    ApiRule(
        category="class_lookup_reference",
        group="class_lookup",
        target_class="Ljava/lang/ClassLoader;",
        methods=frozenset({"loadClass"}),
        description="ClassLoader class lookup API reference.",
        limitations=COMMON_LIMITATIONS + (
            "Class lookup alone does not establish dynamic payload loading.",
        ),
    ),

    # --------------------------------------------------
    # Reflection
    # --------------------------------------------------

    ApiRule(
        category="reflection_usage",
        group="reflection",
        target_class="Ljava/lang/reflect/Method;",
        methods=frozenset({"invoke"}),
        description="Reflective method invocation reference.",
        limitations=COMMON_LIMITATIONS,
    ),

    ApiRule(
        category="reflection_usage",
        group="reflection",
        target_class="Ljava/lang/reflect/Constructor;",
        methods=frozenset({"newInstance"}),
        description="Reflective constructor invocation reference.",
        limitations=COMMON_LIMITATIONS,
    ),

    ApiRule(
        category="reflection_usage",
        group="reflection",
        target_class="Ljava/lang/Class;",
        methods=frozenset({
            "forName",
            "getMethod",
            "getDeclaredMethod",
            "getDeclaredField",
        }),
        description="Java reflection lookup API reference.",
        limitations=COMMON_LIMITATIONS,
    ),

    ApiRule(
        category="native_library_loading",
        group="native_loading",
        target_class="Ljava/lang/System;",
        methods=frozenset({
            "load",
            "loadLibrary",
        }),
        description="Native library loading API reference.",
        limitations=COMMON_LIMITATIONS,
    ),



    ApiRule(
        category="process_execution",
        group="process_execution",
        target_class="Ljava/lang/Runtime;",
        methods=frozenset({"exec"}),
        description="Runtime process execution API reference.",
        limitations=COMMON_LIMITATIONS,
    ),

    ApiRule(
        category="process_execution",
        group="process_execution",
        target_class="Ljava/lang/ProcessBuilder;",
        methods=frozenset({"start"}),
        description="ProcessBuilder process execution API reference.",
        limitations=COMMON_LIMITATIONS,
    ),


    ApiRule(
        category="crypto_usage",
        group="cryptography",
        target_class="Ljavax/crypto/Cipher;",
        methods=frozenset({
            "getInstance",
            "init",
            "doFinal",
        }),
        description="Cryptographic cipher API reference.",
        limitations=COMMON_LIMITATIONS,
    ),

    ApiRule(
        category="crypto_usage",
        group="cryptography",
        target_class="Ljava/security/MessageDigest;",
        methods=frozenset({"getInstance", "digest"}),
        description="Message digest API reference.",
        limitations=COMMON_LIMITATIONS,
    ),

    ApiRule(
        category="crypto_usage",
        group="cryptography",
        target_class="Ljavax/crypto/Mac;",
        methods=frozenset({"getInstance", "doFinal"}),
        description="Message authentication code API reference.",
        limitations=COMMON_LIMITATIONS,
    ),

    ApiRule(
        category="network_api_usage",
        group="network",
        target_class="Ljava/net/URL;",
        methods=frozenset({"openConnection", "openStream"}),
        description="URL connection API reference.",
        limitations=COMMON_LIMITATIONS + (
            "A network API reference does not prove a network request occurred.",
        ),
    ),

    ApiRule(
        category="network_api_usage",
        group="network",
        target_class="Ljava/net/HttpURLConnection;",
        methods=frozenset({
            "connect",
            "getInputStream",
            "getOutputStream",
        }),
        description="HTTP connection API reference.",
        limitations=COMMON_LIMITATIONS + (
            "A network API reference does not identify a destination.",
        ),
    ),

    ApiRule(
        category="network_api_usage",
        group="network",
        target_class="Ljava/net/Socket;",
        methods=frozenset({"<init>", "connect"}),
        description="Socket communication API reference.",
        limitations=COMMON_LIMITATIONS,
    ),

    ApiRule(
        category="network_api_usage",
        group="network",
        target_class="Lokhttp3/OkHttpClient;",
        methods=frozenset({"newCall"}),
        description="OkHttp request creation API reference.",
        limitations=COMMON_LIMITATIONS,
    ),

    ApiRule(
        category="network_api_usage",
        group="network",
        target_class="Lokhttp3/Call;",
        methods=frozenset({"execute", "enqueue"}),
        description="OkHttp request execution API reference.",
        limitations=COMMON_LIMITATIONS,
    ),
)


def _build_api_index():
    index = {}

    for rule in API_CATALOG:
        for method in rule.methods:
            key = (rule.target_class, method)

            index.setdefault(key, []).append(rule)

    return {
        key: tuple(rules)
        for key, rules in index.items()
    }


API_INDEX = _build_api_index()


def find_api_rules(
    target_class: str,
    target_method: str,
) -> tuple[ApiRule, ...]:

    return API_INDEX.get(
        (target_class, target_method),
        (),
    )