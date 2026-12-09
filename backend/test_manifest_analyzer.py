
import json

from app.analyzers.manifest_analyzer import analyze_manifest


APK_PATH = r"C:\Users\samee\Downloads\app-release.apk"

if __name__ == "__main__":
    result = analyze_manifest(APK_PATH)

    print(json.dumps(result, indent=4))
