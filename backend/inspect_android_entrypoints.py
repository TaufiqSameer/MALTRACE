from loguru import logger

logger.disable("androguard")

from androguard.misc import AnalyzeAPK

ANDROID_NS = (
    "{http://schemas.android.com/apk/res/android}"
)

APK_PATH = r"C:\Users\samee\Downloads\app-release.apk"

MAX_INHERITANCE_DEPTH = 15


CALLBACKS = {
    "activity": {
        "onCreate", "onStart", "onRestart", "onResume",
        "onPostResume", "onPause", "onStop", "onDestroy",
        "onNewIntent", "onActivityResult",
        "onRequestPermissionsResult",
        "onSaveInstanceState", "onRestoreInstanceState",
        "onUserLeaveHint", "onBackPressed",
    },

    "service": {
        "onCreate", "onStartCommand", "onBind",
        "onUnbind", "onRebind", "onDestroy",
        "onTaskRemoved", "onHandleIntent",
    },

    "receiver": {
        "onReceive",
    },

    "provider": {
        "onCreate", "query", "insert", "update",
        "delete", "getType", "openFile",
        "openAssetFile", "call",
    },

    "application": {
        "onCreate", "onTerminate", "onLowMemory",
        "onTrimMemory", "onConfigurationChanged",
    },
}


def resolve_class_name(name, package_name):

    if not name:
        return None

    if name.startswith("."):
        return package_name + name

    if "." not in name:
        return package_name + "." + name

    return name


def to_descriptor(class_name):

    return "L" + class_name.replace(".", "/") + ";"


def inspect_class_hierarchy(dx, descriptor, callback_names):

    current_descriptor = descriptor

    visited = set()
    hierarchy = []
    callbacks = []

    external_superclass = None
    resolution_reason = None

    for depth in range(MAX_INHERITANCE_DEPTH):

        if not current_descriptor:
            break

        if current_descriptor in visited:
            resolution_reason = "inheritance_cycle_detected"
            break

        visited.add(current_descriptor)

        class_analysis = dx.get_class_analysis(
            current_descriptor
        )

        if class_analysis is None:
            external_superclass = current_descriptor
            resolution_reason = "class_not_present_in_analysis"
            break

        if class_analysis.is_external():
            external_superclass = current_descriptor
            resolution_reason = "external_class_implementation_unavailable"
            break

        hierarchy.append(current_descriptor)

        for method in class_analysis.get_methods():

            if method.is_external():
                continue

            if method.name in callback_names:

                callbacks.append({
    "class": current_descriptor,
    "method": method.name,
    "descriptor": method.descriptor,
    "descriptor_repr": repr(method.descriptor),
    "normalized_descriptor": "".join(
        method.descriptor.split()
    ),
    "inheritance_depth": depth,
})

        current_descriptor = class_analysis.extends

        if current_descriptor == "Ljava/lang/Object;":
            break

    else:
        resolution_reason = "maximum_inheritance_depth_reached"

    return {
        "hierarchy": hierarchy,
        "callbacks": callbacks,
        "external_superclass": external_superclass,
        "resolution_reason": resolution_reason,
    }


def main():

    print("Loading APK and generating XREF graph...")

    apk, dex_objects, dx = AnalyzeAPK(APK_PATH)

    package_name = apk.get_package()

    manifest = apk.get_android_manifest_xml()

    if manifest is None:
        raise RuntimeError("Android manifest could not be parsed.")

    application = manifest.find("application")

    if application is None:
        raise RuntimeError("Application element not found.")

    components = []

    component_types = {
        "activity": "activity",
        "activity-alias": "activity",
        "service": "service",
        "receiver": "receiver",
        "provider": "provider",
    }

    for element in application:

        tag = element.tag

        if tag not in component_types:
            continue

        name = element.get(ANDROID_NS + "name")
        implementation_name = name

        if tag == "activity-alias":
            implementation_name = (
                element.get(ANDROID_NS + "targetActivity")
            )

        resolved_name = resolve_class_name(
            implementation_name,
            package_name,
        )

        descriptor = (
            to_descriptor(resolved_name)
            if resolved_name else None
        )

        exported_value = element.get(
            ANDROID_NS + "exported"
        )

        if exported_value is None:
            exported_declared = None
        else:
            exported_declared = (
                exported_value.lower() == "true"
            )

        components.append({
            "type": component_types[tag],
            "manifest_tag": tag,
            "name": name,
            "implementation_name": implementation_name,
            "descriptor": descriptor,
            "exported_declared": exported_declared,
            "has_intent_filter": bool(
                element.findall("intent-filter")
            ),
        })

    application_name = application.get(
        ANDROID_NS + "name"
    )

    if application_name:
        resolved_name = resolve_class_name(
            application_name,
            package_name,
        )

        components.append({
            "type": "application",
            "manifest_tag": "application",
            "name": application_name,
            "implementation_name": application_name,
            "descriptor": to_descriptor(resolved_name),
            "exported_declared": None,
            "has_intent_filter": False,
        })

    print("\n========== APK INFORMATION ==========")
    print("Package:", package_name)
    print("DEX files:", len(dex_objects))
    print("Analysis classes:", len(dx.get_classes()))

    print("\n========== MANIFEST ENTRY POINTS ==========")

    for component in components:

        print("\n" + "-" * 60)

        print("Type:", component["type"])
        print("Manifest tag:", component["manifest_tag"])
        print("Declared name:", component["name"])
        print(
            "Implementation:",
            component["implementation_name"],
        )
        print("Descriptor:", component["descriptor"])
        print(
            "Exported declared:",
            component["exported_declared"],
        )
        print(
            "Has intent filter:",
            component["has_intent_filter"],
        )

        descriptor = component["descriptor"]

        if not descriptor:
            print("ERROR: Component implementation not identified.")
            continue

        result = inspect_class_hierarchy(
            dx,
            descriptor,
            CALLBACKS[component["type"]],
        )

        print("\nDEX inheritance chain:")

        if result["hierarchy"]:
            for class_name in result["hierarchy"]:
                print("  ", class_name)
        else:
            print("   No internal DEX class resolved.")

        print("\nCallback candidates:")

        if result["callbacks"]:

            for callback in result["callbacks"]:

                print(
                    f"\n  {callback['class']} "
                    f"-> {callback['method']}"
                )

                print(
                    "     Raw descriptor:",
                    callback["descriptor_repr"],
                )

                print(
                    "     Normalized descriptor:",
                    callback["normalized_descriptor"],
                )

                print(
                    "     Inheritance depth:",
                    callback["inheritance_depth"],
                )

        else:
            print("   No callback implementation found in DEX.")

        print(
            "\nExternal superclass:",
            result["external_superclass"],
        )

        print(
            "Resolution note:",
            result["resolution_reason"],
        )

    print("\n========== SUMMARY ==========")

    print("Manifest components:", len(components))

    is_custom_application = (
        application_name is not None
        and application_name != "android.app.Application"
    )

    print(
        "Declared application class:",
        application_name or "<implicit default>",
    )

    print(
        "Custom application class:",
        is_custom_application,
    )

    print("\nDiagnostic completed.")


if __name__ == "__main__":
    main()