
from pathlib import Path
import logging

logging.getLogger("androguard").setLevel(logging.WARNING)
from androguard.core.apk import APK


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
        }
    except (FileNotFoundError, ValueError):
        raise
    except Exception as exc:
        raise RuntimeError(f"Manifest analysis failed: {exc}") from exc
