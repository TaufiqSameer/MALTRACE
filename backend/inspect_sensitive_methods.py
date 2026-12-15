
from loguru import logger
logger.disable("androguard")

from androguard.core.apk import APK
from androguard.core.dex import DEX


apk_path = r"C:\Users\samee\Downloads\app-release.apk"

apk = APK(apk_path)


sensitive_patterns = {
    "SMS": [
        "SmsManager",
        "sendTextMessage",
        "sendMultipartTextMessage",
    ],
    "Telephony": [
        "TelephonyManager",
        "getDeviceId",
        "getImei",
        "getSubscriberId",
    ],
    "Location": [
        "LocationManager",
        "requestLocationUpdates",
        "getLastKnownLocation",
    ],
    "Network": [
        "HttpURLConnection",
        "Socket;",
        "okhttp",
        "URL;",
    ],
    "Dynamic Code Loading": [
        "DexClassLoader",
        "PathClassLoader",
        "InMemoryDexClassLoader",
        "loadClass",
    ],
    "Reflection": [
        "java/lang/reflect",
        "Method;->invoke",
    ],
    "Process Execution": [
        "Runtime;->exec",
        "ProcessBuilder",
    ],
    "File Operations": [
        "FileOutputStream",
        "FileInputStream",
        "delete",
        "renameTo",
    ],
}

for dex_name in apk.get_dex_names():
    dex = DEX(apk.get_file(dex_name))

    print(f"\nDEX FILE: {dex_name}")

    for method in dex.get_methods():
        method_info = (
            method.get_class_name()
            + "->"
            + method.get_name()
            + method.get_descriptor()
        )

        for category, patterns in sensitive_patterns.items():
            if any(pattern.lower() in method_info.lower()
                   for pattern in patterns):
                print(f"[{category}] {method_info}")
