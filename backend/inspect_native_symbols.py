
from io import BytesIO
from zipfile import ZipFile
from pathlib import Path
from collections import defaultdict
from elftools.elf.elffile import ELFFile
apk_path = Path(
    r"C:\Users\samee\Downloads\app-release.apk"
)
TARGET_LIBRARIES = {
    "libapp.so",
    "libflutter.so",
}
API_RULES = {
    "Network": {
        "socket", "connect", "send", "recv",
        "sendto", "recvfrom", "getaddrinfo",
    },

    "File Operations": {
        "open", "openat", "read", "write",
        "unlink", "rename", "mkdir",
        "fopen", "fread", "fwrite",
    },

    "Process Execution": {
        "execve", "system", "fork", "vfork",
        "popen",
    },

    "Dynamic Loading": {
        "dlopen", "dlsym", "dlclose",
        "dlerror",
    },

    "Cryptography": {
        "AES_encrypt", "AES_decrypt",
        "EVP_EncryptInit_ex",
        "EVP_DecryptInit_ex",
        "EVP_DigestInit_ex",
        "RAND_bytes",
    },

    "Logging": {
        "__android_log_print",
        "__android_log_write",
        "__android_log_vprint",
    },
}
def get_imported_symbols(elf_bytes: bytes) -> set:
    elf = ELFFile(BytesIO(elf_bytes))
    imported_symbols = set()
    dynsym = elf.get_section_by_name(".dynsym")
    if dynsym is None:
        return imported_symbols
    for symbol in dynsym.iter_symbols():
        if symbol["st_shndx"] == "SHN_UNDEF":
            if symbol.name:
                imported_symbols.add(symbol.name)

    return imported_symbols


def classify_symbols(symbols: set) -> dict:

    findings = defaultdict(list)

    for symbol in symbols:

        for category, api_names in API_RULES.items():

            if symbol in api_names:
                findings[category].append(symbol)

    return findings


if not apk_path.exists():
    raise FileNotFoundError(apk_path)



native_results = []

with ZipFile(apk_path, "r") as apk:

    for entry in apk.infolist():

        filename = Path(entry.filename).name

        if filename not in TARGET_LIBRARIES:
            continue

        elf_bytes = apk.read(entry)

        symbols = get_imported_symbols(elf_bytes)
        findings = classify_symbols(symbols)

        architecture = entry.filename.split("/")[1]

        native_results.append({
            "library": filename,
            "path": entry.filename,
            "architecture": architecture,
            "imported_symbol_count": len(symbols),
            "findings": {
                category: sorted(findings.get(category, []))
                for category in API_RULES
            }
        })


for result in native_results:

    print("\n" + "=" * 60)
    print("Library:", result["library"])
    print("Architecture:", result["architecture"])
    print("Path:", result["path"])
    print("Imported symbols:", result["imported_symbol_count"])

    for category, symbols in result["findings"].items():

        print(f"\n{category}: {len(symbols)}")

        for symbol in symbols:
            print("  ", symbol)
