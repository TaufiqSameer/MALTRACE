
from pathlib import Path

from androguard.core.apk import APK
from androguard.core.dex import DEX


def analyze_dex(apk_path: str | Path) -> dict:
    apk_path = Path(apk_path)
    if not apk_path.exists():
        raise FileNotFoundError(f"APK does not exist: {apk_path}")
    if not apk_path.is_file():
        raise ValueError("Provided path is not a file")
    if apk_path.suffix.lower() != ".apk":
        raise ValueError("Expected an APK file")
    apk = APK(str(apk_path))
    if not apk.is_valid_APK():
        raise ValueError("Invalid APK file")
    dex_names = list(apk.get_dex_names())
    dex_results = []
    for dex_name in dex_names:
        try:
            dex_bytes = apk.get_file(dex_name)
            if not dex_bytes:
                raise ValueError("DEX file is empty or unavailable")
            dex = DEX(dex_bytes)
            dex_results.append({
                "name": dex_name,
                "size_bytes": len(dex_bytes),
                "dex_version": dex.version,
                "class_count": len(dex.get_classes()),
                "method_reference_count": len(dex.get_methods()),
                "status": "analyzed",
                "error": None,
            })
        except Exception as exc:
            dex_results.append({
                "name": dex_name,
                "size_bytes": None,
                "dex_version": None,
                "class_count": None,
                "method_reference_count": None,
                "status": "failed",
                "error": str(exc),
            })
    return {
        "dex_file_count": len(dex_names),
        "analyzed_count": sum(
            item["status"] == "analyzed"
            for item in dex_results
        ),
        "failed_count": sum(
            item["status"] == "failed"
            for item in dex_results
        ),
        "dex_files": dex_results,
    }
