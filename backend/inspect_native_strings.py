
from zipfile import ZipFile
from pathlib import Path
import re

apk_path = Path(
    r"C:\Users\samee\Downloads\app-release.apk"
)

TARGET = "lib/arm64-v8a/libapp.so"

MIN_STRING_LENGTH = 6

pattern = re.compile(
    rb"[\x20-\x7E]{" + str(MIN_STRING_LENGTH).encode() + rb",}"
)

if not apk_path.exists():
    raise FileNotFoundError(apk_path)

with ZipFile(apk_path, "r") as apk:

    try:
        binary = apk.read(TARGET)
    except KeyError:
        raise ValueError(f"Missing target library: {TARGET}")

strings = pattern.findall(binary)

decoded_strings = [
    item.decode("ascii", errors="replace")
    for item in strings
]

print("Library:", TARGET)
print("Binary size:", len(binary))
print("Extracted strings:", len(decoded_strings))

print("\n========== FIRST 100 STRINGS ==========")

for item in decoded_strings[:100]:
    print(item)

print("\n========== URL-LIKE STRINGS ==========")

url_pattern = re.compile(
    r"https?://[^\s\"'<>]+",
    re.IGNORECASE
)

urls = set()

for item in decoded_strings:
    urls.update(url_pattern.findall(item))

for url in sorted(urls):
    print(url)

print("\nTotal URL-like strings:", len(urls))
