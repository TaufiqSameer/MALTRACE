import json
from pathlib import Path
from zipfile import ZipFile

from loguru import logger
logger.disable("androguard")

from androguard.core.apk import APK
from androguard.core.dex import DEX

from app.services.framework_detector import detect_frameworks


APK_PATH = Path(
    r"C:\Users\samee\Downloads\app-release.apk"
)


def main():
    apk = APK(str(APK_PATH))

    if not apk.is_valid_APK():
        raise ValueError("Invalid APK")

    dex_names = list(apk.get_dex_names())

    dex_classes = set()

    for dex_name in dex_names:
        dex = DEX(apk.get_file(dex_name))

        for class_def in dex.get_classes():
            dex_classes.add(class_def.get_name())

    with ZipFile(APK_PATH) as archive:
        entries = [
            item.filename
            for item in archive.infolist()
        ]

    result = detect_frameworks(
        entries=entries,
        dex_classes=dex_classes,
        package_name=apk.get_package(),
    )

    print(json.dumps(result, indent=4))


if __name__ == "__main__":
    main()