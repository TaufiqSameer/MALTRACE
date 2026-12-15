
from androguard.core.apk import APK
from androguard.core.dex import DEX

apk_path = r"C:\Users\samee\Downloads\app-release.apk"

apk = APK(apk_path)

for dex_name in apk.get_dex_names():
    dex_bytes = apk.get_file(dex_name)
    dex = DEX(dex_bytes)

    print(f"\nDEX FILE: {dex_name}")

    methods = dex.get_methods()

    print(f"Total method IDs: {len(methods)}")

    for method in methods[:20]:
        print(
            method.get_class_name(),
            method.get_name(),
            method.get_descriptor()
        )
