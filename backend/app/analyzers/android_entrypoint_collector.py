from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.analyzers.android_entrypoint_catalog import (
    COMPONENT_CALLBACKS,
    normalize_descriptor,
)
from app.models.evidence import EvidenceOrigin
from app.services.origin_attributor import OriginAttributor


ANDROID_NS = "http://schemas.android.com/apk/res/android"


# ---------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------

@dataclass(frozen=True)
class ComponentConstructor:
    """
    Represents a constructor declared directly by a manifest component.
    """

    implementation_class: str
    descriptor: str
    origin: EvidenceOrigin


@dataclass(frozen=True)
class CallbackImplementation:
    """
    Represents an Android callback implementation discovered
    in the component's inheritance hierarchy.
    """

    name: str
    descriptor: str
    implementation_class: str
    inheritance_depth: int
    callback_origin: EvidenceOrigin


@dataclass(frozen=True)
class EntryPoint:
    """
    Represents a manifest-declared Android component and its
    discovered constructors and callback implementations.
    """

    component_type: str
    declared_name: str
    implementation_class: str
    component_origin: EvidenceOrigin
    exported: bool | None
    has_intent_filter: bool
    permission: str | None
    callbacks: tuple[CallbackImplementation, ...]
    hierarchy_status: str
    unresolved_superclass: str | None = None
    component_constructor: ComponentConstructor | None = None


@dataclass(frozen=True)
class EntryPointCollection:
    """
    Collection of Android entrypoint candidates for an APK.
    """

    package_name: str
    entry_points: tuple[EntryPoint, ...]
    warnings: tuple[str, ...] = ()


# ---------------------------------------------------------------------
# Manifest helper functions
# ---------------------------------------------------------------------

def _android_attr(element: Any, name: str) -> str | None:
    """Read an Android-namespaced manifest attribute."""

    return element.get(
        f"{{{ANDROID_NS}}}{name}"
    )


def _resolve_class_name(
    name: str,
    package_name: str,
) -> str:
    """
    Resolve manifest class names into fully qualified Java names.

    Examples:
        .MainActivity -> com.example.MainActivity
        MainActivity  -> com.example.MainActivity
        com.foo.Main  -> com.foo.Main
    """

    if name.startswith("."):
        return f"{package_name}{name}"

    if "." not in name:
        return f"{package_name}.{name}"

    return name


def _to_descriptor(class_name: str) -> str:
    """Convert a fully qualified Java class name to a DEX descriptor."""

    return f"L{class_name.replace('.', '/')};"


def _parse_exported(value: str | None) -> bool | None:
    """Parse the manifest exported attribute without guessing."""

    if value is None:
        return None

    value = value.strip().lower()

    if value == "true":
        return True

    if value == "false":
        return False

    return None


def _get_manifest_root(apk: Any) -> Any:
    """Retrieve the Android manifest XML root element."""

    manifest = apk.get_android_manifest_xml()

    if hasattr(manifest, "getroot"):
        manifest = manifest.getroot()

    return manifest


# ---------------------------------------------------------------------
# Android EntryPoint Collector
# ---------------------------------------------------------------------

class AndroidEntryPointCollector:
    """
    Collect manifest-declared Android components, constructors
    and callback implementations.

    Responsibilities:

        1. Parse Android manifest components.
        2. Resolve component names.
        3. Handle activity aliases.
        4. Walk component inheritance hierarchies.
        5. Identify callback implementations using exact signatures.
        6. Identify no-argument constructors declared by components.
        7. Attribute component, constructor and callback origins.
        8. Preserve unresolved hierarchy boundaries.

    This collector does not calculate call-graph reachability.

    Finding a constructor or callback implementation does not prove
    that it executes in every application scenario.
    """

    COMPONENT_TAGS = {
        "activity": "activity",
        "activity-alias": "activity",
        "service": "service",
        "receiver": "receiver",
        "provider": "provider",
    }

    def __init__(
        self,
        max_hierarchy_depth: int = 15,
    ) -> None:

        if (
            not isinstance(max_hierarchy_depth, int)
            or isinstance(max_hierarchy_depth, bool)
            or max_hierarchy_depth < 1
        ):
            raise ValueError(
                "max_hierarchy_depth must be a positive integer"
            )

        self.max_hierarchy_depth = max_hierarchy_depth

    # -----------------------------------------------------------------
    # Public APK collection method
    # -----------------------------------------------------------------

    def collect(
        self,
        apk_path: str,
    ) -> EntryPointCollection:
        """
        Load an APK and collect its Android entrypoints.
        """

        from androguard.misc import AnalyzeAPK

        apk, _dex_objects, dx = AnalyzeAPK(apk_path)

        return self.collect_from_analysis(
            apk,
            dx,
        )

    # -----------------------------------------------------------------
    # Reuse existing Androguard analysis
    # -----------------------------------------------------------------

    def collect_from_analysis(
        self,
        apk: Any,
        dx: Any,
    ) -> EntryPointCollection:
        """
        Collect entrypoints using an existing Androguard analysis.

        This avoids parsing an APK multiple times when the collector
        is used by another analyzer.
        """

        root = _get_manifest_root(apk)

        package_name = (
            root.get("package")
            or apk.get_package()
            or ""
        )

        if not package_name:
            raise ValueError(
                "Could not determine APK package name"
            )

        origin_attributor = OriginAttributor(
            package_name
        )

        application = root.find("application")

        if application is None:
            return EntryPointCollection(
                package_name=package_name,
                entry_points=(),
                warnings=(
                    "Manifest does not contain an application element",
                ),
            )

        entry_points: list[EntryPoint] = []
        warnings: list[str] = []

        # -------------------------------------------------------------
        # Application component
        # -------------------------------------------------------------

        application_name = _android_attr(
            application,
            "name",
        )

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
                        permission=_android_attr(
                            application,
                            "permission",
                        ),
                        origin_attributor=origin_attributor,
                    )
                )



        for element in list(application):

            tag = element.tag

            if tag not in self.COMPONENT_TAGS:
                continue

            component_type = self.COMPONENT_TAGS[tag]

            declared_name = _android_attr(
                element,
                "name",
            )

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

                target_name = _android_attr(
                    element,
                    "targetActivity",
                )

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
                        _android_attr(
                            element,
                            "exported",
                        )
                    ),
                    has_intent_filter=has_intent_filter,
                    permission=permission,
                    origin_attributor=origin_attributor,
                )
            )

        return EntryPointCollection(
            package_name=package_name,
            entry_points=tuple(entry_points),
            warnings=tuple(warnings),
        )

    # -----------------------------------------------------------------
    # Component and callback collection
    # -----------------------------------------------------------------

    def _collect_component(
        self,
        dx: Any,
        component_type: str,
        declared_name: str,
        implementation_name: str,
        exported: bool | None,
        has_intent_filter: bool,
        permission: str | None,
        origin_attributor: OriginAttributor,
    ) -> EntryPoint:
        """
        Collect callback implementations and constructors for one
        manifest-declared component.

        Callback discovery walks the inheritance hierarchy.

        For each callback signature, the nearest internal implementation
        is retained.

        Constructor discovery only considers constructors declared
        directly by the component class (inheritance depth zero).
        """

        callbacks = COMPONENT_CALLBACKS.get(
            component_type,
            frozenset(),
        )

        found_callbacks: dict[
            tuple[str, str],
            CallbackImplementation,
        ] = {}

        component_constructor: ComponentConstructor | None = None

    

        component_origin = origin_attributor.classify(
            _to_descriptor(implementation_name)
        )

        current_descriptor = _to_descriptor(
            implementation_name
        )

        visited: set[str] = set()

        unresolved_superclass: str | None = None
        hierarchy_status = "complete"

        

        for depth in range(self.max_hierarchy_depth):

            if current_descriptor in visited:

                hierarchy_status = "cycle_detected"
                unresolved_superclass = current_descriptor

                break

            visited.add(current_descriptor)

            class_analysis = dx.get_class_analysis(
                current_descriptor
            )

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

                
                if (
                    depth == 0
                    and name == "<init>"
                    and descriptor == "()V"
                    and component_constructor is None
                ):

                    component_constructor = ComponentConstructor(
                        implementation_class=current_descriptor,
                        descriptor=descriptor,
                        origin=origin_attributor.classify(
                            current_descriptor
                        ),
                    )


                signature = (
                    name,
                    descriptor,
                )

                if signature not in callbacks:
                    continue

                if signature not in found_callbacks:

                    found_callbacks[signature] = (
                        CallbackImplementation(
                            name=name,
                            descriptor=descriptor,
                            implementation_class=current_descriptor,
                            inheritance_depth=depth,
                            callback_origin=origin_attributor.classify(
                                current_descriptor
                            ),
                        )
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
            implementation_class=_to_descriptor(
                implementation_name
            ),
            component_origin=component_origin,
            exported=exported,
            has_intent_filter=has_intent_filter,
            permission=permission,
            callbacks=ordered_callbacks,
            hierarchy_status=hierarchy_status,
            unresolved_superclass=unresolved_superclass,
            component_constructor=component_constructor,
        )