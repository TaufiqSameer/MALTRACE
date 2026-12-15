
from loguru import logger
logger.disable("androguard")

from androguard.core.apk import APK
from androguard.core.dex import DEX

apk_path = r"C:\Users\samee\Downloads\app-release.apk"

apk = APK(apk_path)

if not apk.is_valid_APK():
    raise ValueError("Invalid APK")

total_invocations = 0
displayed = 0
limit = 40

for dex_name in apk.get_dex_names():
    dex = DEX(apk.get_file(dex_name))
    print(f"\nDEX FILE: {dex_name}")
    for class_def in dex.get_classes():
        for method in class_def.get_methods():
            if method.get_code() is None:
                continue
            for offset, instruction in method.get_instructions_idx():
                instruction_name = instruction.get_name()
                if not instruction_name.startswith("invoke-"):
                    continue
                total_invocations += 1

                if displayed < limit:
                    print("\n------------------------------")
                    print("Caller class:", method.get_class_name())
                    print("Caller method:", method.get_name())
                    print("Caller descriptor:", method.get_descriptor())
                    print("DEX offset:", offset)
                    print("Instruction:", instruction_name)
                    print("Instruction output:", instruction.get_output())

                    displayed += 1

print("\n========== SUMMARY ==========")
print("Total invocation instructions:", total_invocations)
print("Displayed:", displayed)
