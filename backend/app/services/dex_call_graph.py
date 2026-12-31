from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Iterable


MethodKey = tuple[str, str, str]


@dataclass(frozen=True)
class ReachabilityResult:
    reached_methods: frozenset[MethodKey]
    missing_roots: frozenset[MethodKey]
    explored_nodes: int
    truncated: bool

    def classify(
        self,
        method: MethodKey,
        known_methods: set[MethodKey],
        coverage_complete: bool,
    ) -> str:
        """
        Classify a method's reachability conservatively.

        'not_reached' means not reached in the observed, sufficiently
        complete static DEX graph. It does not prove runtime unreachability.
        """

        if method in self.reached_methods:
            return "reachable_from_entrypoint"

        if method not in known_methods:
            return "unknown"

        if not coverage_complete:
            return "unknown"

        if self.truncated or self.missing_roots:
            return "unknown"

        return "not_reached"


class DexCallGraph:
    """
    Directed graph of internal DEX method references.

    Nodes represent internal methods.
    Edges represent observed caller-to-callee XREF relationships.

    External methods are not graph nodes and cannot be traversed.
    """

    def __init__(self) -> None:
        self.nodes: set[MethodKey] = set()
        self.adjacency: dict[MethodKey, set[MethodKey]] = defaultdict(set)

    def add_node(self, method: MethodKey) -> None:
        """Add an internal method to the graph."""
        self.nodes.add(method)
        self.adjacency[method]

    def add_edge(
        self,
        caller: MethodKey,
        callee: MethodKey,
    ) -> bool:
        """
        Add an observed call edge.

        Both methods must already exist as internal graph nodes.
        Returns False when either endpoint is unavailable.
        """

        if caller not in self.nodes or callee not in self.nodes:
            return False

        self.adjacency[caller].add(callee)
        return True

    def traverse(
        self,
        roots: Iterable[MethodKey],
        max_nodes: int = 100_000,
        max_depth: int = 100,
    ) -> ReachabilityResult:
        """
        Perform bounded breadth-first traversal from entrypoint methods.

        Missing roots are reported separately. They are never silently
        treated as unreachable.
        """

        if (
            not isinstance(max_nodes, int)
            or isinstance(max_nodes, bool)
            or max_nodes <= 0
        ):
            raise ValueError("max_nodes must be a positive integer")

        if (
            not isinstance(max_depth, int)
            or isinstance(max_depth, bool)
            or max_depth < 0
        ):
            raise ValueError("max_depth must be a non-negative integer")

        reached: set[MethodKey] = set()
        missing_roots: set[MethodKey] = set()

        queue: deque[tuple[MethodKey, int]] = deque()

        for root in sorted(set(roots)):
            if root not in self.nodes:
                missing_roots.add(root)
                continue

            if root not in reached:
                reached.add(root)
                queue.append((root, 0))

        truncated = len(reached) > max_nodes

        if truncated:
            reached = set(sorted(reached)[:max_nodes])
            queue = deque((node, 0) for node in sorted(reached))

        while queue and not truncated:
            current, depth = queue.popleft()

            neighbors = sorted(self.adjacency[current])

            for neighbor in neighbors:

                if neighbor in reached:
                    continue
                if depth >= max_depth:
                    truncated = True
                    break

                if len(reached) >= max_nodes:
                    truncated = True
                    break

                reached.add(neighbor)
                queue.append((neighbor, depth + 1))

        return ReachabilityResult(
            reached_methods=frozenset(reached),
            missing_roots=frozenset(missing_roots),
            explored_nodes=len(reached),
            truncated=truncated,
        )