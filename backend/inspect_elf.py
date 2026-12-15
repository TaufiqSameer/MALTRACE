
from io import BytesIO
from zipfile import ZipFile
from pathlib import Path

from elftools.elf.elffile import ELFFile


apk_path = Path(
    r"C:\Users\samee\Downloads\app-release.apk"
)

TARGET_LIBRARIES = {
    "libapp.so",
    "libflutter.so",
}


def inspect_elf(elf_bytes: bytes) -> dict:

    elf = ELFFile(BytesIO(elf_bytes))

    sections = []

    for section in elf.iter_sections():
        sections.append({
            "name": section.name,
            "size": section["sh_size"],
            "type": section["sh_type"],
        })

    dependencies = []

    dynamic_section = elf.get_section_by_name(".dynamic")

    if dynamic_section:
        for tag in dynamic_section.iter_tags():
            if tag.entry.d_tag == "DT_NEEDED":
                dependencies.append(tag.needed)

    imported_symbols = []

    dynsym = elf.get_section_by_name(".dynsym")

    if dynsym:
        for symbol in dynsym.iter_symbols():

            if symbol["st_shndx"] == "SHN_UNDEF":
                if symbol.name:
                    imported_symbols.append(symbol.name)

    return {
        "elf_class": elf.elfclass,
        "endianness": elf.little_endian,
        "machine": elf.header["e_machine"],
        "type": elf.header["e_type"],
        "entry_point": elf.header["e_entry"],
        "section_count": len(sections),
        "sections": sections,
        "dependencies": sorted(set(dependencies)),
        "imported_symbol_count": len(imported_symbols),
        "imported_symbols": sorted(set(imported_symbols)),
    }


if not apk_path.exists():
    raise FileNotFoundError(apk_path)


with ZipFile(apk_path, "r") as apk:

    for entry in apk.infolist():

        filename = Path(entry.filename).name

        if filename not in TARGET_LIBRARIES:
            continue

        print("\n" + "=" * 60)
        print("ELF FILE:", entry.filename)
        print("=" * 60)

        elf_bytes = apk.read(entry)

        try:
            result = inspect_elf(elf_bytes)

            print("ELF class:", result["elf_class"])
            print("Little endian:", result["endianness"])
            print("Machine:", result["machine"])
            print("Type:", result["type"])
            print("Entry point:", hex(result["entry_point"]))

            print("\nSection count:", result["section_count"])

            print("\nSections:")

            for section in result["sections"]:
                print(
                    section["name"],
                    section["type"],
                    section["size"],
                )

            print("\nDependencies:")

            for dependency in result["dependencies"]:
                print(dependency)

            print(
                "\nImported symbol count:",
                result["imported_symbol_count"],
            )

            print("\nFirst 30 imported symbols:")

            for symbol in result["imported_symbols"][:30]:
                print(symbol)

        except Exception as exc:
            print("ELF analysis failed:", exc)
