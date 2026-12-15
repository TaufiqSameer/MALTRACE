
from loguru import logger
logger.disable("androguard")

from collections import Counter
from androguard.core.apk import APK
from androguard.core.dex import DEX

apk_path = r"C:\Users\samee\Downloads\app-release.apk"

apk = APK(apk_path)

if not apk.is_valid_APK():
    raise ValueError("Invalid APK")

package_name = apk.get_package()

class_names = []

for dex_name in apk.get_dex_names():
    dex = DEX(apk.get_file(dex_name))

    for class_def in dex.get_classes():
        class_names.append(class_def.get_name())

print("APK package:", package_name)
print("Total defined classes:", len(class_names))

print("\n========== APPLICATION NAMESPACE CHECK ==========")

app_prefix = "L" + package_name.replace(".", "/") + "/"

app_classes = [
    name for name in class_names
    if name.startswith(app_prefix)
]

print("Classes matching package prefix:", len(app_classes))

for name in app_classes[:30]:
    print(name)

print("\n========== TOP LEVEL NAMESPACE SUMMARY ==========")

namespace_counts = Counter()

for name in class_names:
    parts = name.strip("L;").split("/")

    if len(parts) >= 2:
        namespace = "/".join(parts[:2])
    else:
        namespace = parts[0]

    namespace_counts[namespace] += 1

for namespace, count in namespace_counts.most_common(30):
    print(f"{namespace}: {count}")
