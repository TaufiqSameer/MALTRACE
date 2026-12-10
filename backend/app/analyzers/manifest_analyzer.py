
from pathlib import Path
import logging

logging.getLogger("androguard").setLevel(logging.WARNING)
from androguard.core.apk import APK


PERMISSION_RULES = {
    "android.permission.READ_SMS": {
        "category": "sms",
        "description": "Can read SMS messages.",
    },
    "android.permission.RECEIVE_SMS": {
        "category": "sms",
        "description": "Can receive SMS messages.",
    },
    "android.permission.SEND_SMS": {
        "category": "sms",
        "description": "Can send SMS messages.",
    },
    "android.permission.READ_CALL_LOG": {
        "category": "call_logs",
        "description": "Can read call history.",
    },
    "android.permission.WRITE_CALL_LOG": {
        "category": "call_logs",
        "description": "Can modify call history.",
    },
    "android.permission.READ_CONTACTS": {
        "category": "contacts",
        "description": "Can read contacts.",
    },
    "android.permission.WRITE_CONTACTS": {
        "category": "contacts",
        "description": "Can modify contacts.",
    },
    "android.permission.ACCESS_FINE_LOCATION": {
        "category": "location",
        "description": "Can request precise location.",
    },
    "android.permission.ACCESS_COARSE_LOCATION": {
        "category": "location",
        "description": "Can request approximate location.",
    },
    "android.permission.RECORD_AUDIO": {
        "category": "microphone",
        "description": "Can record audio.",
    },
    "android.permission.CAMERA": {
        "category": "camera",
        "description": "Can access the camera.",
    },
    "android.permission.READ_PHONE_STATE": {
        "category": "phone",
        "description": "Can access certain phone-state information.",
    },
    "android.permission.READ_EXTERNAL_STORAGE": {
        "category": "storage",
        "description": "Can read shared external storage on supported Android versions.",
    },
    "android.permission.WRITE_EXTERNAL_STORAGE": {
        "category": "storage",
        "description": "Can write shared external storage on supported Android versions.",
    },
    "android.permission.MANAGE_EXTERNAL_STORAGE": {
        "category": "storage",
        "description": "Requests broad access to shared storage.",
    },
}

def classify_permissions(permissions: list[str]) -> list[dict]:
    findings = []

    for permission in permissions:
        rule = PERMISSION_RULES.get(permission)

        if rule:
            findings.append({
                "permission": permission,
                "category": rule["category"],
                "description": rule["description"],
                "observation": "Sensitive permission declared in manifest.",
            })

    return findings



def analyze_manifest(apk_path: str | Path) -> dict:
    apk_path = Path(apk_path)
    if not apk_path.exists():
        raise FileNotFoundError(f"APK not found: {apk_path}")
    if not apk_path.is_file():
        raise ValueError("The supplied path is not a file.")
    if apk_path.suffix.lower() != ".apk":
        raise ValueError("Expected an .apk file.")
    try:
        apk = APK(str(apk_path))
        if not apk.is_valid_APK():
            raise ValueError("Invalid or unreadable APK.")
        permissions = sorted(set(apk.get_permissions()))
        permission_findings = classify_permissions(permissions)
        exported_components = analyze_exported_components(apk)
        application_flags = analyze_application_flags(apk)
        return {
            "package_name": apk.get_package(),
            "app_name": apk.get_app_name(),
            "version_name": apk.get_androidversion_name(),
            "version_code": apk.get_androidversion_code(),
            "min_sdk": apk.get_min_sdk_version(),
            "target_sdk": apk.get_target_sdk_version(),
            "main_activity": apk.get_main_activity(),
            "permissions": permissions,
            "components": {
                "activities": apk.get_activities(),
                "services": apk.get_services(),
                "receivers": apk.get_receivers(),
                "providers": apk.get_providers(),
            },
            "security_analysis": {
    "permission_findings": permission_findings,
    "component_export_status": exported_components,
    "application_flags": application_flags,
},
        }
    except (FileNotFoundError, ValueError):
        raise
    except Exception as exc:
        raise RuntimeError(f"Manifest analysis failed: {exc}") from exc

    


ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

COMPONENT_TAGS = {
    "activity",
    "activity-alias",
    "service",
    "receiver",
    "provider",
}


def analyze_exported_components(apk) -> list[dict]:
    manifest = apk.get_android_manifest_xml()
    if manifest is None:
        return []
    application = manifest.find("application")
    if application is None:
        return []
    results = []
    for component in application:
        component_type = component.tag
        if component_type not in COMPONENT_TAGS:
            continue
        name = component.get(f"{ANDROID_NS}name")
        exported_value = component.get(f"{ANDROID_NS}exported")
        if exported_value is None:
            exported_declared = None
        else:
            exported_declared = exported_value.lower() == "true"

        intent_filter_count = len(component.findall("intent-filter"))

        results.append({
            "type": component_type,
            "name": name,
            "exported_declared": exported_declared,
            "has_intent_filter": intent_filter_count > 0,
            "intent_filter_count": intent_filter_count,
            "permission": component.get(f"{ANDROID_NS}permission"),
        })

    return results


def parse_manifest_bool(value: str | None) -> bool | None:
    if value is None:
        return None

    return value.lower() == "true"


def analyze_application_flags(apk) -> dict:
    manifest = apk.get_android_manifest_xml()

    if manifest is None:
        return {}

    application = manifest.find("application")

    if application is None:
        return {}

    return {
        "debuggable": parse_manifest_bool(
            application.get(f"{ANDROID_NS}debuggable")
        ),
        "uses_cleartext_traffic": parse_manifest_bool(
            application.get(f"{ANDROID_NS}usesCleartextTraffic")
        ),
        "allow_backup": parse_manifest_bool(
            application.get(f"{ANDROID_NS}allowBackup")
        ),
    }

