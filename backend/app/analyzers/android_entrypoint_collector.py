from __future__ import annotations

from dataclasses import dataclass
from typing import Any
import xml.etree.ElementTree as ET

from app.analyzers.android_entrypoint_catalog import (
    COMPONENT_CALLBACKS,
    normalize_descriptor,
)


ANDROID_NS = "http://schemas.android.com/apk/res/android"


@dataclass(frozen=True)
class CallbackImplementation:
    name: str
    descriptor: str
    implementation_class: str
    inheritance_depth: int


@dataclass(frozen=True)
class EntryPoint:
    component_type: str
    declared_name: str
    implementation_class: str
    exported: bool | None
    has_intent_filter: bool
    permission: str | None
    callbacks: tuple[CallbackImplementation, ...]
    hierarchy_status: str
    unresolved_superclass: str | None = None


@dataclass(frozen=True)
class EntryPointCollection:
    package_name: str
    entry_points: tuple[EntryPoint, ...]
    warnings: tuple[str, ...] = ()


def _android_attr(element: Any, name: str) -> str | None:
    """Read an Android-namespaced manifest attribute."""
    return element.get(f"{{{ANDROID_NS}}}{name}")


def _resolve_class_name(name: str, package_name: str) -> str:
    """Resolve manifest class names to fully qualified Java names."""
    if name.startswith("."):
        return f"{package_name}{name}"

    if "." not in name:
        return f"{package_name}.{name}"

    return name


def _to_descriptor(class_name: str) -> str:
    return f"L{class_name.replace('.', '/')};"


def _parse_exported(value: str | None) -> bool | None:
    if value is None:
        return None

    value = value.strip().lower()
    if value == "true":
        return True
    if value == "false":
        return False

    return None


def _get_manifest_root(apk: Any) -> Any:
    manifest = apk.get_android_manifest_xml()
    if hasattr(manifest, "getroot"):
        manifest = manifest.getroot()

    return manifest


class AndroidEntryPointCollector:
    """
    Collect manifest-declared Android components and their callback methods.

    The collector only reports callback implementations found in internal
    DEX classes. It does not infer that a callback executes in every scenario.
    """

    COMPONENT_TAGS = {
        "activity": "activity",
        "activity-alias": "activity",
        "service": "service",
        "receiver": "receiver",
        "provider": "provider",
    }

    def __init__(self, max_hierarchy_depth: int = 15) -> None:
        if max_hierarchy_depth < 1:
            raise ValueError("max_hierarchy_depth must be at least 1")

        self.max_hierarchy_depth = max_hierarchy_depth

    def collect(self, apk_path: str) -> EntryPointCollection:
        from androguard.misc import AnalyzeAPK

        apk, _dex_objects, dx = AnalyzeAPK(apk_path)

        root = _get_manifest_root(apk)
        package_name = root.get("package") or apk.get_package() or ""

        if not package_name:
            raise ValueError("Could not determine APK package name")

        application = root.find("application")
        if application is None:
            return EntryPointCollection(
                package_name=package_name,
                entry_points=(),
                warnings=("Manifest does not contain an application element",),
            )

        entry_points: list[EntryPoint] = []
        warnings: list[str] = []

        application_name = _android_attr(application, "name")

        if application_name:
            resolved = _resolve_class_name(
                application_name,
                package_name,
            )

            if resolved == "android.app.Application":
                warnings.append(
                    "Manifest explicitly names the platform default "
                    "Application class; no custom Application entrypoint."
                )
            else:
                entry_points.append(
                    self._collect_component(
                        dx=dx,
                        component_type="application",
                        declared_name=resolved,
                        implementation_name=resolved,
                        exported=None,
                        has_intent_filter=False,
                        permission=_android_attr(application, "permission"),
                    )
                )
                self._collect_component(
                    dx=dx,
                    component_type="application",
                    declared_name=resolved,
                    implementation_name=resolved,
                    exported=None,
                    has_intent_filter=False,
                    permission=_android_attr(application, "permission"),
                )
            

        for element in list(application):
            tag = element.tag
            if tag not in self.COMPONENT_TAGS:
                continue

            component_type = self.COMPONENT_TAGS[tag]
            declared_name = _android_attr(element, "name")

            if not declared_name:
                warnings.append(
                    f"Skipping {tag} without android:name"
                )
                continue

            resolved_declared_name = _resolve_class_name(
                declared_name,
                package_name,
            )

            if tag == "activity-alias":
                target_name = _android_attr(element, "targetActivity")
                if not target_name:
                    warnings.append(
                        f"Activity alias {resolved_declared_name} "
                        "has no targetActivity"
                    )
                    continue

                implementation_name = _resolve_class_name(
                    target_name,
                    package_name,
                )
            else:
                implementation_name = resolved_declared_name

            has_intent_filter = any(
                child.tag == "intent-filter"
                for child in list(element)
            )

            permission = (
                _android_attr(element, "permission")
                or _android_attr(application, "permission")
            )

            entry_points.append(
                self._collect_component(
                    dx=dx,
                    component_type=component_type,
                    declared_name=resolved_declared_name,
                    implementation_name=implementation_name,
                    exported=_parse_exported(
                        _android_attr(element, "exported")
                    ),
                    has_intent_filter=has_intent_filter,
                    permission=permission,
                )
            )

        return EntryPointCollection(
            package_name=package_name,
            entry_points=tuple(entry_points),
            warnings=tuple(warnings),
        )

    def _collect_component(
        self,
        dx: Any,
        component_type: str,
        declared_name: str,
        implementation_name: str,
        exported: bool | None,
        has_intent_filter: bool,
        permission: str | None,
    ) -> EntryPoint:
        callbacks = COMPONENT_CALLBACKS.get(component_type, frozenset())
        found_callbacks: dict[
            tuple[str, str], CallbackImplementation
        ] = {}

        current_descriptor = _to_descriptor(implementation_name)
        visited: set[str] = set()
        unresolved_superclass: str | None = None
        hierarchy_status = "complete"

        for depth in range(self.max_hierarchy_depth):
            if current_descriptor in visited:
                hierarchy_status = "cycle_detected"
                unresolved_superclass = current_descriptor
                break

            visited.add(current_descriptor)

            class_analysis = dx.get_class_analysis(current_descriptor)

            if class_analysis is None:
                hierarchy_status = "class_not_found"
                unresolved_superclass = current_descriptor
                break

            if class_analysis.is_external():
                hierarchy_status = "external_boundary"
                unresolved_superclass = current_descriptor
                break

            for method_analysis in class_analysis.get_methods():
                if method_analysis.is_external():
                    continue

                method = method_analysis.get_method()

                if method.get_class_name() != current_descriptor:
                    continue

                name = method.get_name()
                descriptor = normalize_descriptor(
                    method.get_descriptor()
                )
                signature = (name, descriptor)

                if signature not in callbacks:
                    continue

                if signature not in found_callbacks:
                    found_callbacks[signature] = CallbackImplementation(
                        name=name,
                        descriptor=descriptor,
                        implementation_class=current_descriptor,
                        inheritance_depth=depth,
                    )

            vm_class = class_analysis.get_vm_class()
            superclass = vm_class.get_superclassname()

            if not superclass:
                break

            current_descriptor = superclass

        else:
            hierarchy_status = "depth_limit"
            unresolved_superclass = current_descriptor

        ordered_callbacks = tuple(
            found_callbacks[key]
            for key in sorted(found_callbacks)
        )

        return EntryPoint(
            component_type=component_type,
            declared_name=declared_name,
            implementation_class=_to_descriptor(implementation_name),
            exported=exported,
            has_intent_filter=has_intent_filter,
            permission=permission,
            callbacks=ordered_callbacks,
            hierarchy_status=hierarchy_status,
            unresolved_superclass=unresolved_superclass,
        )