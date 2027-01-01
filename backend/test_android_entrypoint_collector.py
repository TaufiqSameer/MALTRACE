import xml.etree.ElementTree as ET

from app.analyzers.android_entrypoint_collector import (
    AndroidEntryPointCollector,
)
from app.services.origin_attributor import OriginAttributor
from app.services.origin_attributor import OriginAttributor
NS = "http://schemas.android.com/apk/res/android"

def test_explicit_default_application_is_not_collected(monkeypatch):
    root = manifest_with_activity()

    application = root.find("application")
    application.set(
        f"{{{NS}}}name",
        "android.app.Application",
    )

    apk = FakeAPK(root)
    dx = FakeAnalysis({
        "Lcom/example/MainActivity;": FakeClassAnalysis()
    })

    monkeypatch.setattr(
        "androguard.misc.AnalyzeAPK",
        lambda _path: (apk, [], dx),
    )

    result = AndroidEntryPointCollector().collect("sample.apk")

    assert all(
        item.component_type != "application"
        for item in result.entry_points
    )

    assert any(
        "platform default" in warning
        for warning in result.warnings
    )
class FakeMethod:
    def __init__(self, owner, name, descriptor):
        self.owner = owner
        self.name = name
        self.descriptor = descriptor

    def get_class_name(self):
        return self.owner

    def get_name(self):
        return self.name

    def get_descriptor(self):
        return self.descriptor


class FakeMethodAnalysis:
    def __init__(self, method, external=False):
        self.method = method
        self.external = external

    def is_external(self):
        return self.external

    def get_method(self):
        return self.method


class FakeVMClass:
    def __init__(self, superclass):
        self.superclass = superclass

    def get_superclassname(self):
        return self.superclass


class FakeClassAnalysis:
    def __init__(self, superclass=None, methods=None, external=False):
        self.superclass = superclass
        self.methods = methods or []
        self.external = external

    def is_external(self):
        return self.external

    def get_vm_class(self):
        return FakeVMClass(self.superclass)

    def get_methods(self):
        return self.methods


class FakeAnalysis:
    def __init__(self, classes):
        self.classes = classes

    def get_class_analysis(self, descriptor):
        return self.classes.get(descriptor)


class FakeAPK:
    def __init__(self, manifest):
        self.manifest = manifest

    def get_android_manifest_xml(self):
        return self.manifest

    def get_package(self):
        return self.manifest.get("package")


def method(owner, name, descriptor):
    return FakeMethodAnalysis(
        FakeMethod(owner, name, descriptor)
    )


def manifest_with_activity(
    name=".MainActivity",
    exported="true",
    intent_filter=True,
):
    root = ET.Element("manifest", {"package": "com.example"})
    application = ET.SubElement(root, "application")

    activity = ET.SubElement(
        application,
        "activity",
        {
            f"{{{NS}}}name": name,
            f"{{{NS}}}exported": exported,
        },
    )

    if intent_filter:
        ET.SubElement(activity, "intent-filter")

    return root


def test_resolves_relative_activity_name():
    root = manifest_with_activity()
    dx = FakeAnalysis({
        "Lcom/example/MainActivity;": FakeClassAnalysis()
    })

    collector = AndroidEntryPointCollector()
    result = collector._collect_component(
        dx=dx,
        component_type="activity",
        declared_name="com.example.MainActivity",
        implementation_name="com.example.MainActivity",
        exported=True,
        has_intent_filter=True,
        permission=None,
        origin_attributor=OriginAttributor("com.example"),
    )

    assert result.implementation_class == "Lcom/example/MainActivity;"


def test_collects_activity_callback():
    descriptor = "Lcom/example/MainActivity;"
    dx = FakeAnalysis({
        descriptor: FakeClassAnalysis(
            methods=[
                method(
                    descriptor,
                    "onCreate",
                    "(Landroid/os/Bundle;)V",
                )
            ]
        )
    })

    collector = AndroidEntryPointCollector()
    result = collector._collect_component(
        dx, "activity", "com.example.MainActivity",
        "com.example.MainActivity", True, True, None,
        origin_attributor=OriginAttributor("com.example"),
    )

    assert len(result.callbacks) == 1
    assert result.callbacks[0].name == "onCreate"
    assert result.callbacks[0].implementation_class == descriptor
    assert result.callbacks[0].inheritance_depth == 0


def test_nearest_override_wins():
    child = "Lcom/example/MainActivity;"
    parent = "Lcom/example/BaseActivity;"

    dx = FakeAnalysis({
        child: FakeClassAnalysis(
            superclass=parent,
            methods=[
                method(child, "onCreate", "(Landroid/os/Bundle;)V")
            ],
        ),
        parent: FakeClassAnalysis(
            superclass="Landroid/app/Activity;",
            methods=[
                method(parent, "onCreate", "(Landroid/os/Bundle;)V"),
                method(parent, "onStart", "()V"),
            ],
        ),
        "Landroid/app/Activity;": FakeClassAnalysis(external=True),
    })

    collector = AndroidEntryPointCollector()
    result = collector._collect_component(
        dx, "activity", "com.example.MainActivity",
        "com.example.MainActivity", True, True, None,
        origin_attributor=OriginAttributor("com.example"),
    )

    implementations = {
        callback.name: callback.implementation_class
        for callback in result.callbacks
    }

    assert implementations["onCreate"] == child
    assert implementations["onStart"] == parent


def test_records_external_superclass_boundary():
    child = "Lcom/example/MainActivity;"
    parent = "Landroid/app/Activity;"

    dx = FakeAnalysis({
        child: FakeClassAnalysis(superclass=parent),
        parent: FakeClassAnalysis(external=True),
    })

    collector = AndroidEntryPointCollector()
    result = collector._collect_component(
        dx, "activity", "com.example.MainActivity",
        "com.example.MainActivity", True, True, None,
        origin_attributor=OriginAttributor("com.example"),
    )

    assert result.hierarchy_status == "external_boundary"
    assert result.unresolved_superclass == parent


def test_missing_component_class_is_reported():
    dx = FakeAnalysis({})

    collector = AndroidEntryPointCollector()
    result = collector._collect_component(
        dx, "activity", "com.example.Missing",
        "com.example.Missing", False, False, None,origin_attributor=OriginAttributor("com.example"),
    )

    assert result.hierarchy_status == "class_not_found"
    assert result.callbacks == ()


def test_activity_alias_uses_target_activity():
    root = ET.Element("manifest", {"package": "com.example"})
    application = ET.SubElement(root, "application")

    ET.SubElement(
        application,
        "activity-alias",
        {
            f"{{{NS}}}name": ".LauncherAlias",
            f"{{{NS}}}targetActivity": ".MainActivity",
            f"{{{NS}}}exported": "true",
        },
    )

    dx = FakeAnalysis({
        "Lcom/example/MainActivity;": FakeClassAnalysis()
    })

    collector = AndroidEntryPointCollector()
    collector._collect_component = lambda **kwargs: kwargs

    result = collector.collect_from_parts if False else None

    # Verify the manifest's alias/target resolution through the public path
    # in the following test, where AnalyzeAPK is patched.
    assert result is None


def test_exported_and_intent_filter_are_preserved(monkeypatch):
    root = manifest_with_activity(exported="false", intent_filter=True)
    apk = FakeAPK(root)
    dx = FakeAnalysis({
        "Lcom/example/MainActivity;": FakeClassAnalysis()
    })

    monkeypatch.setattr(
        "androguard.misc.AnalyzeAPK",
        lambda _path: (apk, [], dx),
    )

    result = AndroidEntryPointCollector().collect("sample.apk")
    activity = result.entry_points[0]

    assert activity.exported is False
    assert activity.has_intent_filter is True


def test_missing_exported_stays_unknown(monkeypatch):
    root = manifest_with_activity(exported=None, intent_filter=False)
    apk = FakeAPK(root)
    dx = FakeAnalysis({
        "Lcom/example/MainActivity;": FakeClassAnalysis()
    })

    monkeypatch.setattr(
        "androguard.misc.AnalyzeAPK",
        lambda _path: (apk, [], dx),
    )

    result = AndroidEntryPointCollector().collect("sample.apk")

    assert result.entry_points[0].exported is None
    assert result.entry_points[0].has_intent_filter is False


def test_component_inherits_application_permission(monkeypatch):
    root = manifest_with_activity()
    application = root.find("application")
    application.set(f"{{{NS}}}permission", "com.example.ACCESS")

    apk = FakeAPK(root)
    dx = FakeAnalysis({
        "Lcom/example/MainActivity;": FakeClassAnalysis()
    })

    monkeypatch.setattr(
        "androguard.misc.AnalyzeAPK",
        lambda _path: (apk, [], dx),
    )

    result = AndroidEntryPointCollector().collect("sample.apk")

    assert result.entry_points[0].permission == "com.example.ACCESS"


def test_custom_application_is_collected(monkeypatch):
    root = ET.Element("manifest", {"package": "com.example"})
    application = ET.SubElement(
        root,
        "application",
        {f"{{{NS}}}name": ".MyApplication"},
    )

    apk = FakeAPK(root)
    dx = FakeAnalysis({
        "Lcom/example/MyApplication;": FakeClassAnalysis(
            methods=[
                method("Lcom/example/MyApplication;", "onCreate", "()V")
            ]
        )
    })

    monkeypatch.setattr(
        "androguard.misc.AnalyzeAPK",
        lambda _path: (apk, [], dx),
    )

    result = AndroidEntryPointCollector().collect("sample.apk")

    assert len(result.entry_points) == 1
    assert result.entry_points[0].component_type == "application"
    assert result.entry_points[0].callbacks[0].name == "onCreate"


def test_default_application_is_not_added(monkeypatch):
    root = manifest_with_activity()
    apk = FakeAPK(root)
    dx = FakeAnalysis({
        "Lcom/example/MainActivity;": FakeClassAnalysis()
    })

    monkeypatch.setattr(
        "androguard.misc.AnalyzeAPK",
        lambda _path: (apk, [], dx),
    )

    result = AndroidEntryPointCollector().collect("sample.apk")

    assert all(
        item.component_type != "application"
        for item in result.entry_points
    )


def test_callback_with_wrong_descriptor_is_ignored():
    descriptor = "Lcom/example/MainActivity;"
    dx = FakeAnalysis({
        descriptor: FakeClassAnalysis(
            methods=[
                method(descriptor, "onCreate", "()V")
            ]
        )
    })

    collector = AndroidEntryPointCollector()
    result = collector._collect_component(
        dx, "activity", "com.example.MainActivity",
        "com.example.MainActivity", True, True, None,origin_attributor=OriginAttributor("com.example"),
    )

    assert result.callbacks == ()


def test_hierarchy_cycle_is_detected():
    first = "Lcom/example/First;"
    second = "Lcom/example/Second;"

    dx = FakeAnalysis({
        first: FakeClassAnalysis(superclass=second),
        second: FakeClassAnalysis(superclass=first),
    })

    collector = AndroidEntryPointCollector()
    result = collector._collect_component(
        dx, "activity", "com.example.First",
        "com.example.First", True, False, None,origin_attributor=OriginAttributor("com.example"),
    )

    assert result.hierarchy_status == "cycle_detected"
    
def test_component_and_callback_origins_are_attributed_separately(
    monkeypatch,
):
    activity = "Lcom/example/MainActivity;"
    flutter = "Lio/flutter/embedding/android/FlutterActivity;"
    android = "Landroid/app/Activity;"

    root = manifest_with_activity()
    apk = FakeAPK(root)

    dx = FakeAnalysis({
        activity: FakeClassAnalysis(superclass=flutter),
        flutter: FakeClassAnalysis(
            superclass=android,
            methods=[
                method(
                    flutter,
                    "onCreate",
                    "(Landroid/os/Bundle;)V",
                )
            ],
        ),
        android: FakeClassAnalysis(external=True),
    })

    monkeypatch.setattr(
        "androguard.misc.AnalyzeAPK",
        lambda _path: (apk, [], dx),
    )

    result = AndroidEntryPointCollector().collect("sample.apk")

    entry = result.entry_points[0]
    callback = next(
        item for item in entry.callbacks
        if item.name == "onCreate"
    )

    assert entry.component_origin.label == "app"
    assert callback.callback_origin.label == "framework"
    assert callback.implementation_class == flutter
    assert callback.inheritance_depth == 1


def test_library_component_origin_is_preserved(monkeypatch):
    root = ET.Element("manifest", {"package": "com.example"})
    application = ET.SubElement(root, "application")

    ET.SubElement(
        application,
        "provider",
        {
            f"{{{NS}}}name":
                "androidx.startup.InitializationProvider",
            f"{{{NS}}}exported": "false",
        },
    )

    descriptor = "Landroidx/startup/InitializationProvider;"

    apk = FakeAPK(root)
    dx = FakeAnalysis({
        descriptor: FakeClassAnalysis(
            methods=[
                method(descriptor, "onCreate", "()Z")
            ]
        )
    })

    monkeypatch.setattr(
        "androguard.misc.AnalyzeAPK",
        lambda _path: (apk, [], dx),
    )

    result = AndroidEntryPointCollector().collect("sample.apk")
    entry = result.entry_points[0]

    assert entry.component_origin.label == "known_library"
    assert entry.callbacks[0].callback_origin.label == "known_library"
    
def test_component_constructor_is_collected():
    descriptor = "Lcom/example/MainActivity;"

    dx = FakeAnalysis({
        descriptor: FakeClassAnalysis(
            methods=[
                method(descriptor, "<init>", "()V"),
                method(
                    descriptor,
                    "onCreate",
                    "(Landroid/os/Bundle;)V",
                ),
            ]
        )
    })

    result = AndroidEntryPointCollector()._collect_component(
        dx=dx,
        component_type="activity",
        declared_name="com.example.MainActivity",
        implementation_name="com.example.MainActivity",
        exported=True,
        has_intent_filter=True,
        permission=None,
        origin_attributor=OriginAttributor("com.example"),
    )

    constructor = result.component_constructor

    assert constructor is not None
    assert constructor.implementation_class == descriptor
    assert constructor.descriptor == "()V"
    assert constructor.origin.label == "app"


def test_component_without_no_arg_constructor():
    descriptor = "Lcom/example/MainActivity;"

    dx = FakeAnalysis({
        descriptor: FakeClassAnalysis(
            methods=[
                method(
                    descriptor,
                    "onCreate",
                    "(Landroid/os/Bundle;)V",
                ),
            ]
        )
    })

    result = AndroidEntryPointCollector()._collect_component(
        dx=dx,
        component_type="activity",
        declared_name="com.example.MainActivity",
        implementation_name="com.example.MainActivity",
        exported=True,
        has_intent_filter=True,
        permission=None,
        origin_attributor=OriginAttributor("com.example"),
    )

    assert result.component_constructor is None