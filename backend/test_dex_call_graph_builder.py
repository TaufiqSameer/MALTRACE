import pytest

from app.services.dex_call_graph_builder import DexCallGraphBuilder


class FakeMethodAnalysis:
    def __init__(
        self,
        class_name,
        name,
        descriptor="()V",
        external=False,
        xrefs=None,
        xref_error=None,
    ):
        self.class_name = class_name
        self.name = name
        self.descriptor = descriptor
        self.external = external
        self.xrefs = xrefs or []
        self.xref_error = xref_error

    def is_external(self):
        return self.external

    def get_xref_to(self):
        if self.xref_error:
            raise self.xref_error

        return self.xrefs


class FakeClassAnalysis:
    def __init__(
        self,
        methods=None,
        external=False,
        methods_error=None,
    ):
        self.methods = methods or []
        self.external = external
        self.methods_error = methods_error

    def is_external(self):
        return self.external

    def get_methods(self):
        if self.methods_error:
            raise self.methods_error

        return self.methods


class FakeAnalysis:
    def __init__(self, classes):
        self.classes = classes

    def get_classes(self):
        return self.classes


A = ("Lcom/example/A;", "start", "()V")
B = ("Lcom/example/B;", "process", "()V")
C = ("Lcom/example/C;", "execute", "()V")
D = ("Lcom/example/D;", "finish", "()V")
E = ("Landroid/os/Handler;", "post", "()Z")


def make_method(key, **kwargs):
    return FakeMethodAnalysis(
        class_name=key[0],
        name=key[1],
        descriptor=key[2],
        **kwargs,
    )


def make_xref(target):
    return (
        None,
        target,
        100,
    )


def test_registers_internal_methods():
    methods = [
        make_method(A),
        make_method(B),
    ]

    dx = FakeAnalysis([
        FakeClassAnalysis(methods=methods)
    ])

    result = DexCallGraphBuilder().build(dx)

    assert A in result.graph.nodes
    assert B in result.graph.nodes
    assert result.methods_inspected == 2
    assert result.status == "ok"


def test_builds_internal_call_edge():
    method_b = make_method(B)

    method_a = make_method(
        A,
        xrefs=[make_xref(method_b)],
    )

    dx = FakeAnalysis([
        FakeClassAnalysis(methods=[method_a]),
        FakeClassAnalysis(methods=[method_b]),
    ])

    result = DexCallGraphBuilder().build(dx)

    assert B in result.graph.adjacency[A]
    assert result.edges_added == 1
    assert result.status == "ok"


def test_builds_transitive_graph():
    method_c = make_method(C)

    method_b = make_method(
        B,
        xrefs=[make_xref(method_c)],
    )

    method_a = make_method(
        A,
        xrefs=[make_xref(method_b)],
    )

    dx = FakeAnalysis([
        FakeClassAnalysis(methods=[method_a]),
        FakeClassAnalysis(methods=[method_b]),
        FakeClassAnalysis(methods=[method_c]),
    ])

    result = DexCallGraphBuilder().build(dx)
    traversal = result.graph.traverse([A])

    assert traversal.reached_methods == frozenset({
        A, B, C
    })



def test_excludes_external_classes():
    internal = make_method(A)

    external = make_method(
        B,
        external=True,
    )

    dx = FakeAnalysis([
        FakeClassAnalysis(methods=[internal]),
        FakeClassAnalysis(
            methods=[external],
            external=True,
        ),
    ])

    result = DexCallGraphBuilder().build(dx)

    assert A in result.graph.nodes
    assert B not in result.graph.nodes
    assert result.methods_inspected == 1


def test_excludes_external_methods():
    internal = make_method(A)

    external_method = make_method(
        B,
        external=True,
    )

    dx = FakeAnalysis([
        FakeClassAnalysis(
            methods=[internal, external_method]
        )
    ])

    result = DexCallGraphBuilder().build(dx)

    assert A in result.graph.nodes
    assert B not in result.graph.nodes
    assert result.methods_inspected == 1


def test_does_not_add_external_call_targets_as_nodes():
    external_target = make_method(
        E,
        external=True,
    )

    caller = make_method(
        A,
        xrefs=[make_xref(external_target)],
    )

    dx = FakeAnalysis([
        FakeClassAnalysis(methods=[caller]),
    ])

    result = DexCallGraphBuilder().build(dx)

    assert A in result.graph.nodes
    assert E not in result.graph.nodes
    assert result.edges_added == 0



def test_duplicate_xrefs_are_counted():
    target = make_method(B)

    caller = make_method(
        A,
        xrefs=[
            make_xref(target),
            make_xref(target),
        ],
    )

    dx = FakeAnalysis([
        FakeClassAnalysis(methods=[caller]),
        FakeClassAnalysis(methods=[target]),
    ])

    result = DexCallGraphBuilder().build(dx)

    assert result.edges_added == 1
    assert result.duplicate_edges == 1
    assert len(result.graph.adjacency[A]) == 1


def test_malformed_xref_produces_partial_result():
    caller = make_method(
        A,
        xrefs=[
            ("malformed",),
        ],
    )

    dx = FakeAnalysis([
        FakeClassAnalysis(methods=[caller]),
    ])

    result = DexCallGraphBuilder().build(dx)

    assert result.malformed_xrefs == 1
    assert result.analysis_errors == 1
    assert result.status == "partial"
    assert not result.coverage_complete
    assert len(result.warnings) > 0


def test_xref_retrieval_failure_produces_partial_result():
    caller = make_method(
        A,
        xref_error=RuntimeError("XREF unavailable"),
    )

    dx = FakeAnalysis([
        FakeClassAnalysis(methods=[caller]),
    ])

    result = DexCallGraphBuilder().build(dx)

    assert result.analysis_errors == 1
    assert result.status == "partial"
    assert not result.coverage_complete


def test_class_method_retrieval_failure_produces_partial_result():
    dx = FakeAnalysis([
        FakeClassAnalysis(
            methods_error=RuntimeError("Class unavailable")
        )
    ])

    result = DexCallGraphBuilder().build(dx)

    assert result.analysis_errors == 1
    assert result.status == "partial"
    assert not result.coverage_complete



def test_max_methods_limit():
    methods = [
        make_method(A),
        make_method(B),
        make_method(C),
    ]

    dx = FakeAnalysis([
        FakeClassAnalysis(methods=methods)
    ])

    result = DexCallGraphBuilder(
        max_methods=2,
    ).build(dx)

    assert result.methods_inspected == 2
    assert result.stop_reason == "max_methods_reached"
    assert result.status == "partial"
    assert not result.coverage_complete


def test_max_xrefs_limit():
    method_b = make_method(B)
    method_c = make_method(C)

    method_a = make_method(
        A,
        xrefs=[
            make_xref(method_b),
            make_xref(method_c),
        ],
    )

    dx = FakeAnalysis([
        FakeClassAnalysis(
            methods=[method_a, method_b, method_c]
        )
    ])

    result = DexCallGraphBuilder(
        max_xrefs=1,
    ).build(dx)

    assert result.xrefs_examined == 1
    assert result.stop_reason == "max_xrefs_reached"
    assert result.status == "partial"
    assert not result.coverage_complete


def test_empty_analysis_produces_complete_empty_graph():
    dx = FakeAnalysis([])

    result = DexCallGraphBuilder().build(dx)

    assert result.status == "ok"
    assert result.methods_inspected == 0
    assert result.edges_added == 0
    assert result.coverage_complete


@pytest.mark.parametrize(
    "arguments",
    [
        {"max_methods": 0},
        {"max_methods": -1},
        {"max_methods": True},
        {"max_xrefs": 0},
        {"max_xrefs": -1},
        {"max_xrefs": True},
        {"time_limit_seconds": 0},
        {"time_limit_seconds": -1},
        {"time_limit_seconds": True},
    ],
)
def test_invalid_limits_are_rejected(arguments):
    with pytest.raises(ValueError):
        DexCallGraphBuilder(**arguments)
        
def test_method_descriptor_is_normalized():
    raw_descriptor = "(I I Landroid/content/Intent;)V"

    method = FakeMethodAnalysis(
        class_name="Lcom/example/Main;",
        name="onActivityResult",
        descriptor=raw_descriptor,
    )

    dx = FakeAnalysis([
        FakeClassAnalysis(methods=[method])
    ])

    result = DexCallGraphBuilder().build(dx)

    expected = (
        "Lcom/example/Main;",
        "onActivityResult",
        "(IILandroid/content/Intent;)V",
    )

    assert expected in result.graph.nodes