from app.models.evidence import EvidenceOrigin


class OriginAttributor:
    PLATFORM_PREFIXES = (
        "Landroid/",
        "Ljava/",
        "Ljavax/",
        "Ldalvik/",
    )

    APPLICATION_FRAMEWORK_PREFIXES = (
        "Lio/flutter/",
        "Lorg/apache/cordova/",
        "Lcom/facebook/react/",
        "Lcom/unity3d/",
        "Lcom/xamarin/",
        "Lcom/getcapacitor/",
    )

    KNOWN_LIBRARY_PREFIXES = (
        "Landroidx/",
        "Landroid/support/",
        "Lkotlin/",
        "Lkotlinx/",
        "Lorg/jetbrains/",
        "Lorg/intellij/",
        "Lcom/google/",
        "Lcom/facebook/",
        "Lcom/squareup/",
        "Lokhttp3/",
        "Lretrofit2/",
        "Lcom/bumptech/glide/",
        "Lcom/fasterxml/",
        "Lcom/getkeepsafe/",
        "Lcom/jakewharton/",
        "Lorg/apache/",
    )

    def __init__(
        self,
        package_name: str,
        known_library_prefixes: tuple[str, ...] | None = None,
    ):
        if not package_name or not package_name.strip():
            raise ValueError("Package name cannot be empty.")

        self.package_name = package_name.strip()

        self.app_prefix = (
            "L" + self.package_name.replace(".", "/") + "/"
        )

        self.known_library_prefixes = (
            known_library_prefixes
            if known_library_prefixes is not None
            else self.KNOWN_LIBRARY_PREFIXES
        )

    @staticmethod
    def _create_origin(
        label: str,
        basis: str,
        confidence: float,
    ) -> EvidenceOrigin:

        return EvidenceOrigin(
            label=label,
            basis=basis,
            confidence=confidence,
        )

    def classify(self, class_descriptor: str) -> EvidenceOrigin:

        if (
            not isinstance(class_descriptor, str)
            or not class_descriptor.startswith("L")
            or not class_descriptor.endswith(";")
        ):
            return self._create_origin(
                label="unknown",
                basis="invalid_or_unrecognized_class_descriptor",
                confidence=0.0,
            )

        if class_descriptor.startswith(self.app_prefix):
            return self._create_origin(
                label="app",
                basis=(
                    "class_namespace_matches_manifest_package:"
                    f"{self.package_name}"
                ),
                confidence=0.90,
            )

        for prefix in self.APPLICATION_FRAMEWORK_PREFIXES:

            if class_descriptor.startswith(prefix):
                return self._create_origin(
                    label="framework",
                    basis=f"class_namespace_matches_framework:{prefix}",
                    confidence=0.95,
                )

        for prefix in self.known_library_prefixes:

            if class_descriptor.startswith(prefix):
                return self._create_origin(
                    label="known_library",
                    basis=f"class_namespace_matches_known_library:{prefix}",
                    confidence=0.85,
                )
        for prefix in self.PLATFORM_PREFIXES:

            if class_descriptor.startswith(prefix):
                return self._create_origin(
                    label="framework",
                    basis=f"class_namespace_matches_platform:{prefix}",
                    confidence=0.95,
                )
        return self._create_origin(
            label="unknown",
            basis="class_namespace_not_present_in_attribution_catalog",
            confidence=0.0,
        )