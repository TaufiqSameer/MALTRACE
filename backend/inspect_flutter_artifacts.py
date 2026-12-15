
from zipfile import ZipFile
from pathlib import Path

apk_path = Path(r"C:\Users\samee\Downloads\app-release.apk")

if not apk_path.exists():
    raise FileNotFoundError(apk_path)

flutter_artifacts = []

with ZipFile(apk_path, "r") as apk:

    for entry in apk.infolist():
        name = entry.filename

        reasons = []

        if name.startswith("assets/flutter_assets/"):
            reasons.append("Flutter assets")

        if name.startswith("lib/"):
            if "libapp.so" in name:
                reasons.append("Potential compiled Dart application")
            elif "libflutter.so" in name:
                reasons.append("Flutter engine")
            elif name.endswith(".so"):
                reasons.append("Native library")

        if "kernel_blob.bin" in name:
            reasons.append("Dart kernel artifact")

        if "snapshot_blob.bin" in name:
            reasons.append("Dart snapshot artifact")

        if reasons:
            flutter_artifacts.append({
                "name": name,
                "size": entry.file_size,
                "compressed_size": entry.compress_size,
                "reasons": reasons,
            })

print("========== FLUTTER ARTIFACT ANALYSIS ==========")
print("Total matching entries:", len(flutter_artifacts))

for artifact in flutter_artifacts:
    print(f"\nFile: {artifact['name']}")
    print(f"Size: {artifact['size']:,} bytes")
    print(f"Compressed: {artifact['compressed_size']:,} bytes")
    print("Classification:", ", ".join(artifact["reasons"]))
