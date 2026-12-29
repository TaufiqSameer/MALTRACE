import pytest

import app.analyzers.dex_behavior_analyzer as behavior_module

from app.analyzers.context import AnalysisContext
from app.analyzers.dex_behavior_analyzer import DexBehaviorAnalyzer


PACKAGE = "com.example.app"


def create_context(tmp_path):
    apk_path = tmp_path / "sample.apk"
    apk_path.write_bytes(b"sample APK")

    return AnalysisContext(
        analysis_id="test-analysis",
        apk_path=apk_path,
        sha256="a" * 64,
    )


class FakeAPK:

    def get_package(self):
        return PACKAGE


class FakeMethod:

    def __init__(
        self,
        class_name,
        name,
        descriptor="()V",
        xrefs=None,
        external=False,
    ):
        self.class_name = class_name
        self.name = name
        self.descriptor = descriptor
        self.xrefs = xrefs or []
        self.external = external

    def is_external(self):
        return self.external

    def get_xref_to(self):
        return self.xrefs


class FakeClass:

    def __init__(
        self,
        name,
        methods=None,
        external=False,
    ):
        self.name = name
        self.methods = methods or []
        self.external = external

    def is_external(self):
        return self.external

    def get_methods(self):
        return self.methods


class FakeAnalysis:

    def __init__(self, classes=None):
        self.classes = classes or []

    def get_classes(self):
        return self.classes


def install_fake_analysis(
    monkeypatch,
    classes,
    dex_objects=None,
):
    monkeypatch.setattr(
        behavior_module,
        "AnalyzeAPK",
        lambda path: (
            FakeAPK(),
            [object()] if dex_objects is None else dex_objects,
            FakeAnalysis(classes),
        ),
    )


def create_xref(target_class, target_method, offset=10):
    target = FakeMethod(
        class_name=target_class,
        name=target_method,
    )

    return (None, target, offset)



def test_detect_sensitive_api_reference(
    tmp_path, monkeypatch
):
    context = create_context(tmp_path)

    caller = FakeMethod(
        class_name="Lcom/example/app/MessageHandler;",
        name="sendMessage",
        descriptor="()V",
        xrefs=[
            create_xref(
                "Landroid/telephony/SmsManager;",
                "sendTextMessage",
                24,
            )
        ],
    )

    install_fake_analysis(
        monkeypatch,
        [FakeClass(caller.class_name, [caller])],
    )

    result = DexBehaviorAnalyzer().run(context)

    assert result.status == "ok"
    assert result.analyzer == "dex.behavior"
    assert len(result.evidence) == 1

    evidence = result.evidence[0]

    assert evidence.category == "sensitive_api_reference"
    assert evidence.kind == "observation"
    assert evidence.origin.label == "app"
    assert evidence.reachability == "unknown"
    assert evidence.severity == "informational"

    assert evidence.subject.class_name == caller.class_name
    assert evidence.subject.method == "sendMessage()V"

    assert evidence.raw["target"]["method"] == "sendTextMessage"
    assert evidence.raw["instruction_offset"] == 24



@pytest.mark.parametrize(
    "caller_class, expected_origin",
    [
        (
            "Lcom/example/app/Handler;",
            "app",
        ),
        (
            "Landroidx/core/app/ActivityCompat;",
            "known_library",
        ),
        (
            "Ljava/lang/reflect/Method;",
            "framework",
        ),
        (
            "Lunknown/vendor/Helper;",
            "unknown",
        ),
    ],
)
def test_evidence_contains_correct_origin(
    tmp_path,
    monkeypatch,
    caller_class,
    expected_origin,
):
    context = create_context(tmp_path)

    caller = FakeMethod(
        caller_class,
        "testMethod",
        xrefs=[
            create_xref(
                "Ljava/lang/reflect/Method;",
                "invoke",
            )
        ],
    )

    install_fake_analysis(
        monkeypatch,
        [FakeClass(caller_class, [caller])],
    )

    result = DexBehaviorAnalyzer().run(context)

    assert result.status == "ok"
    assert result.evidence[0].origin.label == expected_origin



def test_class_lookup_is_not_dynamic_code_loading(
    tmp_path, monkeypatch
):
    context = create_context(tmp_path)

    caller = FakeMethod(
        "Lcom/example/app/Handler;",
        "resolveClass",
        xrefs=[
            create_xref(
                "Ljava/lang/ClassLoader;",
                "loadClass",
            )
        ],
    )

    install_fake_analysis(
        monkeypatch,
        [FakeClass(caller.class_name, [caller])],
    )

    result = DexBehaviorAnalyzer().run(context)

    assert result.status == "ok"

    assert result.evidence[0].category == (
        "class_lookup_reference"
    )


def test_no_dex_files_returns_skipped(
    tmp_path, monkeypatch
):
    context = create_context(tmp_path)

    install_fake_analysis(
        monkeypatch,
        [],
        dex_objects=[],
    )

    result = DexBehaviorAnalyzer().run(context)

    assert result.status == "skipped"
    assert result.evidence == []


def test_androguard_failure_returns_failed(
    tmp_path, monkeypatch
):
    context = create_context(tmp_path)

    def raise_error(path):
        raise RuntimeError("XREF construction failed")

    monkeypatch.setattr(
        behavior_module,
        "AnalyzeAPK",
        raise_error,
    )

    result = DexBehaviorAnalyzer().run(context)

    assert result.status == "failed"
    assert "XREF construction failed" in result.error


def test_malformed_xref_returns_partial(
    tmp_path, monkeypatch
):
    context = create_context(tmp_path)

    caller = FakeMethod(
        "Lcom/example/app/Handler;",
        "testMethod",
        xrefs=[("malformed",)],
    )

    install_fake_analysis(
        monkeypatch,
        [FakeClass(caller.class_name, [caller])],
    )

    result = DexBehaviorAnalyzer().run(context)

    assert result.status == "partial"
    assert result.metadata["malformed_xrefs"] == 1
    assert result.warnings


# --------------------------------------------------
# Resource limits
# --------------------------------------------------

def test_max_methods_limit(
    tmp_path, monkeypatch
):
    context = create_context(tmp_path)

    methods = [
        FakeMethod("Lcom/example/app/Handler;", "method1"),
        FakeMethod("Lcom/example/app/Handler;", "method2"),
    ]

    install_fake_analysis(
        monkeypatch,
        [FakeClass("Lcom/example/app/Handler;", methods)],
    )

    analyzer = DexBehaviorAnalyzer(max_methods=1)

    result = analyzer.run(context)

    assert result.status == "partial"
    assert result.metadata["stop_reason"] == "max_methods_reached"


def test_max_xrefs_limit(
    tmp_path, monkeypatch
):
    context = create_context(tmp_path)

    caller = FakeMethod(
        "Lcom/example/app/Handler;",
        "testMethod",
        xrefs=[
            create_xref("Ljava/lang/String;", "length", 1),
            create_xref("Ljava/lang/String;", "length", 2),
        ],
    )

    install_fake_analysis(
        monkeypatch,
        [FakeClass(caller.class_name, [caller])],
    )

    analyzer = DexBehaviorAnalyzer(max_xrefs=1)

    result = analyzer.run(context)

    assert result.status == "partial"
    assert result.metadata["stop_reason"] == "max_xrefs_reached"


def test_max_findings_limit(
    tmp_path, monkeypatch
):
    context = create_context(tmp_path)

    caller = FakeMethod(
        "Lcom/example/app/Handler;",
        "testMethod",
        xrefs=[
            create_xref(
                "Landroid/telephony/SmsManager;",
                "sendTextMessage",
                1,
            ),
            create_xref(
                "Landroid/telephony/TelephonyManager;",
                "getImei",
                2,
            ),
        ],
    )

    install_fake_analysis(
        monkeypatch,
        [FakeClass(caller.class_name, [caller])],
    )

    analyzer = DexBehaviorAnalyzer(max_findings=1)

    result = analyzer.run(context)

    assert result.status == "partial"
    assert len(result.evidence) == 1
    assert result.metadata["stop_reason"] == "max_findings_reached"


def test_time_limit(
    tmp_path, monkeypatch
):
    context = create_context(tmp_path)

    caller = FakeMethod(
        "Lcom/example/app/Handler;",
        "testMethod",
    )

    install_fake_analysis(
        monkeypatch,
        [FakeClass(caller.class_name, [caller])],
    )

    clock = [0]

    def fake_monotonic():
        clock[0] += 1
        return clock[0]

    monkeypatch.setattr(
        behavior_module.time,
        "monotonic",
        fake_monotonic,
    )

    analyzer = DexBehaviorAnalyzer(
        time_limit_seconds=0.5
    )

    result = analyzer.run(context)

    assert result.status == "partial"
    assert result.metadata["stop_reason"] == "time_limit_reached"

@pytest.mark.parametrize(
    "arguments",
    [
        {"max_methods": 0},
        {"max_xrefs": -1},
        {"max_findings": 0},
        {"max_methods": True},
        {"time_limit_seconds": 0},
        {"time_limit_seconds": -1},
    ],
)
def test_invalid_limits_are_rejected(arguments):

    with pytest.raises(ValueError):
        DexBehaviorAnalyzer(**arguments)