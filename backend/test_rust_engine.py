from app.services.rust_engine import analyze_apk

apk_path = r"C:\Users\samee\Downloads\app-release.apk"

try:
    result = analyze_apk(apk_path)

    print("Rust engine executed successfully!")
    print("File:", result["file_name"])
    print("Hashes:", result["hashes"])
    print("Entropy:", result["overall_entropy"])

except Exception as exc:
    print("Analysis failed:", exc)