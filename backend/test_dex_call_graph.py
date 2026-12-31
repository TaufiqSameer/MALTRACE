import pytest

from app.services.dex_call_graph import DexCallGraph


A = ("Lcom/example/A;", "start", "()V")
B = ("Lcom/example/B;", "process", "()V")
C = ("Lcom/example/C;", "execute", "()V")
D = ("Lcom/example/D;", "finish", "()V")
E = ("Lcom/example/E;", "unused", "()V")
MISSING = ("Lcom/example/Missing;", "run", "()V")


def create_graph():
    graph = DexCallGraph()

    for method in (A, B, C, D, E):
        graph.add_node(method)

    return graph


def test_add_nodes():
    graph = create_graph()

    assert len(graph.nodes) == 5
    assert A in graph.nodes


def test_add_internal_call_edge():
    graph = create_graph()

    assert graph.add_edge(A, B)
    assert B in graph.adjacency[A]


def test_rejects_edge_to_missing_node():
    graph = create_graph()

    assert not graph.add_edge(A, MISSING)


def test_direct_reachability():
    graph = create_graph()
    graph.add_edge(A, B)

    result = graph.traverse([A])

    assert B in result.reached_methods


def test_transitive_reachability():
    graph = create_graph()

    graph.add_edge(A, B)
    graph.add_edge(B, C)
    graph.add_edge(C, D)

    result = graph.traverse([A])

    assert result.reached_methods == frozenset({
        A, B, C, D
    })


def test_unreachable_method_is_not_reached():
    graph = create_graph()
    graph.add_edge(A, B)

    result = graph.traverse([A])

    assert E not in result.reached_methods
    assert result.classify(
        E,
        graph.nodes,
        coverage_complete=True,
    ) == "not_reached"


def test_reachable_method_classification():
    graph = create_graph()
    graph.add_edge(A, B)

    result = graph.traverse([A])

    assert result.classify(
        B,
        graph.nodes,
        coverage_complete=True,
    ) == "reachable_from_entrypoint"


def test_missing_root_is_recorded():
    graph = create_graph()

    result = graph.traverse([MISSING])

    assert MISSING in result.missing_roots


def test_missing_root_prevents_not_reached_claim():
    graph = create_graph()

    result = graph.traverse([A, MISSING])

    assert result.classify(
        E,
        graph.nodes,
        coverage_complete=True,
    ) == "unknown"


def test_incomplete_graph_produces_unknown():
    graph = create_graph()
    graph.add_edge(A, B)

    result = graph.traverse([A])

    assert result.classify(
        E,
        graph.nodes,
        coverage_complete=False,
    ) == "unknown"


def test_depth_limit_marks_result_truncated():
    graph = create_graph()

    graph.add_edge(A, B)
    graph.add_edge(B, C)
    graph.add_edge(C, D)

    result = graph.traverse([A], max_depth=1)

    assert result.truncated
    assert A in result.reached_methods
    assert B in result.reached_methods
    assert C not in result.reached_methods

    assert result.classify(
        E,
        graph.nodes,
        coverage_complete=True,
    ) == "unknown"


def test_node_limit_marks_result_truncated():
    graph = create_graph()

    graph.add_edge(A, B)
    graph.add_edge(A, C)
    graph.add_edge(A, D)

    result = graph.traverse([A], max_nodes=2)

    assert result.truncated
    assert result.explored_nodes == 2


def test_cycle_does_not_cause_infinite_traversal():
    graph = create_graph()

    graph.add_edge(A, B)
    graph.add_edge(B, C)
    graph.add_edge(C, A)

    result = graph.traverse([A])

    assert result.reached_methods == frozenset({
        A, B, C
    })
    assert not result.truncated


def test_multiple_roots():
    graph = create_graph()

    graph.add_edge(A, B)
    graph.add_edge(C, D)

    result = graph.traverse([A, C])

    assert result.reached_methods == frozenset({
        A, B, C, D
    })


@pytest.mark.parametrize(
    "arguments",
    [
        {"max_nodes": 0},
        {"max_nodes": -1},
        {"max_nodes": True},
        {"max_depth": -1},
        {"max_depth": True},
    ],
)
def test_invalid_traversal_limits(arguments):
    graph = create_graph()

    with pytest.raises(ValueError):
        graph.traverse([A], **arguments)