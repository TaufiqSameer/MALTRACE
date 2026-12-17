
from zipfile import ZipFile
from pathlib import Path
from urllib.parse import urlparse
import re

apk_path = Path(
    r"C:\Users\samee\Downloads\app-release.apk"
)

TARGET = "lib/arm64-v8a/libapp.so"

URL_PATTERN = re.compile(
    rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+",
    re.IGNORECASE
)



def extract_endpoints(binary: bytes):

    endpoints = []
    seen = set()

    for match in URL_PATTERN.finditer(binary):

        raw_url = match.group().decode(
            "ascii",
            errors="strict"
        )

        url = raw_url.rstrip(".,;:!?)]}")

        parsed = urlparse(url)

        if parsed.scheme not in {"http", "https"}:
            continue

        if not parsed.hostname:
            continue

        if url in seen:
            continue

        seen.add(url)

        endpoints.append({
            "url": url,
            "domain": parsed.hostname.lower(),
            "path": parsed.path or "/",
            "offset": match.start(),
            "scheme": parsed.scheme.lower(),
        })

    return endpoints



if not apk_path.exists():
    raise FileNotFoundError(apk_path)

with ZipFile(apk_path, "r") as apk:

    try:
        binary = apk.read(TARGET)
    except KeyError:
        raise ValueError(f"Missing library: {TARGET}")

endpoints = extract_endpoints(binary)

print("Library:", TARGET)
print("Total URL occurrences:", len(endpoints))

print("\n========== ENDPOINT DETAILS ==========")

for endpoint in endpoints:

    print("\nURL:", endpoint["url"])
    print("Domain:", endpoint["domain"])
    print("Path:", endpoint["path"])
    print("Scheme:", endpoint["scheme"])
    print("Offset:", hex(endpoint["offset"]))

unique_domains = sorted({
    item["domain"] for item in endpoints
})

print("\n========== UNIQUE DOMAINS ==========")

for domain in unique_domains:
    print(domain)

print("\nTotal unique domains:", len(unique_domains))
