
from collections import defaultdict
from loguru import logger

logger.disable("androguard")
import re

from androguard.core.apk import APK
from androguard.core.dex import DEX
TARGET_PATTERN = re.compile(
    r"(L[^;]+;)->([^\s(]+)\("
)

apk_path = r"C:\Users\samee\Downloads\app-release.apk"

apk = APK(apk_path)

if not apk.is_valid_APK():
    raise ValueError("Invalid APK")

api_rules = {
    "SMS": {
        "classes": ["Landroid/telephony/SmsManager;"],
        "methods": ["sendTextMessage", "sendMultipartTextMessage"],
    },
    "Telephony": {
        "classes": ["Landroid/telephony/TelephonyManager;"],
        "methods": ["getDeviceId", "getImei", "getSubscriberId"],
    },
    "Location": {
        "classes": ["Landroid/location/LocationManager;"],
        "methods": [
            "getLastKnownLocation",
            "getCurrentLocation",
            "requestLocationUpdates",
        ],
    },
    "Dynamic Code Loading": {
        "classes": [
            "Ldalvik/system/DexClassLoader;",
            "Ldalvik/system/PathClassLoader;",
            "Ljava/lang/ClassLoader;",
        ],
        "methods": ["<init>", "loadClass"],
    },
    "Reflection": {
        "classes": [
            "Ljava/lang/reflect/Method;",
            "Ljava/lang/reflect/Constructor;",
        ],
        "methods": ["invoke", "newInstance"],
    },
    "Process Execution": {
        "classes": [
            "Ljava/lang/Runtime;",
            "Ljava/lang/ProcessBuilder;",
        ],
        "methods": ["exec", "start"],
    },
}

findings = defaultdict(list)
package_name = apk.get_package()
app_prefix = "L" + package_name.replace(".", "/") + ";"

print("APK package:", package_name)
print("Application class prefix:", app_prefix)
total_invocations = 0

for dex_name in apk.get_dex_names():
    dex = DEX(apk.get_file(dex_name))

    for class_def in dex.get_classes():
        for method in class_def.get_methods():

            if method.get_code() is None:
                continue

            for offset, instruction in method.get_instructions_idx():

                instruction_name = instruction.get_name()

                if not instruction_name.startswith("invoke-"):
                    continue

                total_invocations += 1
                output = instruction.get_output()

                match = TARGET_PATTERN.search(output)

                if not match:
                    continue

                target_class = match.group(1)
                target_method = match.group(2)

                for category, rule in api_rules.items():

                    class_match = target_class in rule["classes"]
                    method_match = target_method in rule["methods"]

                    if class_match and method_match:
                        findings[category].append({
                            "caller_class": method.get_class_name(),
                            "caller_method": method.get_name(),
                            "caller_descriptor": method.get_descriptor(),
                            "target_class": target_class,
                            "target_method": target_method,
                            "target": output,
                            "offset": offset,
                            "instruction": instruction_name,
                            "dex_file": dex_name,
                            "is_app_code": method.get_class_name().startswith(app_prefix),
                        })

print("Total invocation instructions:", total_invocations)

print("\n========== CATEGORY SUMMARY ==========")

for category in api_rules:
    records = findings[category]

    unique_callers = {
        (r["caller_class"], r["caller_method"])
        for r in records
    }

    print(f"\n{category}")
    print("Total invocations:", len(records))
    print("Unique caller methods:", len(unique_callers))

    for record in records[:5]:
        print(
            f"  {record['caller_class']} -> "
            f"{record['caller_method']} -> "
            f"{record['target']}"
        )
        
all_findings = [
    record
    for records in findings.values()
    for record in records
]

app_code_count = sum(
    record["is_app_code"] for record in all_findings
)

library_code_count = sum(
    not record["is_app_code"] for record in all_findings
)

print("\n========== CODE ORIGIN SUMMARY ==========")
print("Application-originated matches:", app_code_count)
print("Other namespace matches:", library_code_count)

print("\nTotal matched invocations:", len(all_findings))
        

print("\nTotal matched invocations:", sum(map(len, findings.values())))




