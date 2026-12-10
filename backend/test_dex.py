from pprint import pprint
from app.analyzers.dex_analyzer import analyze_dex

apk_path = r"C:\Users\samee\Downloads\app-release.apk"

result = analyze_dex(apk_path)

pprint(result)