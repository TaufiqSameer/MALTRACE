
import json
from loguru import logger

logger.disable("androguard")
from app.analyzers.manifest_analyzer import analyze_manifest


APK_PATH = r"C:\Users\samee\Downloads\app-release.apk"

result = analyze_manifest(APK_PATH)

print(json.dumps(result["security_analysis"], indent=4))
