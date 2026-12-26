import xml.etree.ElementTree as ET

import pytest

import app.analyzers.manifest_analyzer as manifest_module

from app.analyzers.context import AnalysisContext
from app.analyzers.manifest_analyzer import (
    ManifestAnalyzer,
    classify_permissions,
    analyze_exported_components,
    parse_manifest_bool,
    analyze_application_flags,
)


ANDROID_NS = (
    "{http://schemas.android.com/apk/res/android}"
)


def create_context(tmp_path):
    """Create a temporary APK path for analyzer tests."""

    apk_path = tmp_path / "sample.apk"
    apk_path.write_bytes(b"test APK content")

    return AnalysisContext(
        analysis_id="test-analysis",
        apk_path=apk_path,
        sha256="a" * 64,
    )


def create_manifest_result():
    """Create representative output from analyze_manifest()."""

    return {
        "package_name": "com.example.test",
        "app_name": "Test Application",
        "security_analysis": {
            "permission_findings": [
                {
                    "permission": "android.permission.READ_SMS",
                    "category": "sms",
                    "description": "Can read SMS messages.",
                    "observation": "Sensitive permission declared in manifest.",
                }
            ],
            "component_export_status": [
                {
                    "type": "activity",
                    "name": ".MainActivity",
                    "exported_declared": True,
                    "has_intent_filter": True,
                    "intent_filter_count": 1,
                    "permission": None,
                },
                {
                    "type": "receiver",
                    "name": ".InternalReceiver",
                    "exported_declared": False,
                    "has_intent_filter": False,
                    "intent_filter_count": 0,
                    "permission": None,
                },
            ],
            "application_flags": {
                "debuggable": True,
                "uses_cleartext_traffic": False,
                "allow_backup": True,
            },
        },
    }


def test_classify_sensitive_permissions():

    permissions = [
        "android.permission.READ_SMS",
        "android.permission.CAMERA",
        "android.permission.INTERNET",
    ]

    findings = classify_permissions(permissions)

    assert len(findings) == 2

    categories = {
        finding["category"]
        for finding in findings
    }

    assert categories == {"sms", "camera"}


def test_classify_permissions_with_no_sensitive_permissions():

    findings = classify_permissions([
        "android.permission.INTERNET",
        "android.permission.ACCESS_NETWORK_STATE",
    ])

    assert findings == []


@pytest.mark.parametrize(
    "value, expected",
    [
        ("true", True),
        ("false", False),
        ("TRUE", True),
        ("FALSE", False),
        (None, None),
    ],
)
def test_parse_manifest_bool(value, expected):

    assert parse_manifest_bool(value) is expected

class FakeAPK:

    def __init__(self, manifest):
        self.manifest = manifest

    def get_android_manifest_xml(self):
        return self.manifest


def test_analyze_exported_components():

    xml = f"""
    <manifest xmlns:android="http://schemas.android.com/apk/res/android">
        <application>

            <activity
                android:name=".MainActivity"
                android:exported="true">

                <intent-filter />
            </activity>

            <receiver
                android:name=".InternalReceiver"
                android:exported="false" />

            <service android:name=".UnknownService" />

        </application>
    </manifest>
    """

    manifest = ET.fromstring(xml)

    apk = FakeAPK(manifest)

    results = analyze_exported_components(apk)

    assert len(results) == 3

    assert results[0]["name"] == ".MainActivity"
    assert results[0]["exported_declared"] is True
    assert results[0]["has_intent_filter"] is True

    assert results[1]["exported_declared"] is False

    assert results[2]["exported_declared"] is None



def test_analyze_application_flags():

    xml = f"""
    <manifest xmlns:android="http://schemas.android.com/apk/res/android">
        <application
            android:debuggable="true"
            android:usesCleartextTraffic="false"
            android:allowBackup="true" />
    </manifest>
    """

    manifest = ET.fromstring(xml)

    apk = FakeAPK(manifest)

    flags = analyze_application_flags(apk)

    assert flags == {
        "debuggable": True,
        "uses_cleartext_traffic": False,
        "allow_backup": True,
    }




def test_manifest_analyzer_converts_findings(
    tmp_path, monkeypatch
):

    context = create_context(tmp_path)

    payload = create_manifest_result()

    monkeypatch.setattr(
        manifest_module,
        "analyze_manifest",
        lambda path: payload,
    )

    analyzer = ManifestAnalyzer()

    result = analyzer.run(context)

    assert result.analyzer == "manifest"
    assert result.status == "ok"
    assert result.error is None

    categories = [
        item.category
        for item in result.evidence
    ]

    assert categories == [
        "sensitive_permission",
        "exported_component",
        "debuggable_enabled",
        "backup_allowed",
    ]

    assert len(result.evidence) == 4

    for item in result.evidence:
        assert item.kind == "observation"
        assert item.severity == "informational"


def test_manifest_analyzer_preserves_metadata(
    tmp_path, monkeypatch
):

    context = create_context(tmp_path)

    payload = create_manifest_result()

    monkeypatch.setattr(
        manifest_module,
        "analyze_manifest",
        lambda path: payload,
    )

    result = ManifestAnalyzer().run(context)

    assert result.metadata == payload
    assert result.metadata["package_name"] == "com.example.test"


def test_manifest_analyzer_handles_failure(
    tmp_path, monkeypatch
):

    context = create_context(tmp_path)

    def raise_error(path):
        raise RuntimeError("Manifest parsing failed")

    monkeypatch.setattr(
        manifest_module,
        "analyze_manifest",
        raise_error,
    )

    result = ManifestAnalyzer().run(context)

    assert result.status == "failed"
    assert result.error == (
        "RuntimeError: Manifest parsing failed"
    )
    assert result.evidence == []