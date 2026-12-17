"""Graph traversal and Tier-0 attack-path solver for VANTAGE."""

from __future__ import annotations

from collections import deque
from typing import Any


def _describe_mechanism(edges: list[dict[str, Any]]) -> str:
    """Summarize the chain of active mechanisms along a modeled attack path."""
    parts: list[str] = []
    for edge in edges:
        rule = edge.get("rule_or_control") or edge["id"]
        parts.append(f"{rule} ({edge['claim_type']})")
    return " -> ".join(parts)


def find_modeled_paths(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    starting_conditions: list[dict[str, Any]],
    tier0_targets: list[str],
    max_paths_per_pair: int = 8,
) -> list[dict[str, Any]]:
    """Compute shortest and alternative active attack paths from starting conditions to Tier-0 targets.

    An edge is traversable when ``edge["active"]`` is True. Paths never traverse backward
    through infrastructure-only hosting nodes unless an active edge exists in the graph.
    """
    node_map = {n["id"]: n for n in nodes}
    edge_map = {e["id"]: e for e in edges}
    adj: dict[str, list[dict[str, Any]]] = {}
    for edge in edges:
        if not edge.get("active", False):
            continue
        if edge["source"] not in node_map or edge["target"] not in node_map:
            continue
        adj.setdefault(edge["source"], []).append(edge)

    results: list[dict[str, Any]] = []
    path_counter = 1

    for start in starting_conditions:
        start_id = start["node_id"]
        if start_id not in node_map:
            continue
        for target_id in tier0_targets:
            if target_id not in node_map:
                continue
            found_for_pair: list[tuple[list[str], list[str]]] = []
            # BFS ordered by edge id for deterministic path discovery
            queue: deque[tuple[str, list[str], list[str]]] = deque([(start_id, [start_id], [])])
            while queue and len(found_for_pair) < max_paths_per_pair:
                curr, visited_nodes, used_edges = queue.popleft()
                if curr == target_id and used_edges:
                    found_for_pair.append((visited_nodes, used_edges))
                    continue
                if len(used_edges) >= 8:
                    continue
                for edge in sorted(adj.get(curr, []), key=lambda item: item["id"]):
                    nxt = edge["target"]
                    if nxt in visited_nodes:
                        continue
                    queue.append((nxt, [*visited_nodes, nxt], [*used_edges, edge["id"]]))

            for node_ids, edge_ids in found_for_pair:
                edge_objs = [edge_map[eid] for eid in edge_ids]
                results.append(
                    {
                        "path_id": f"PATH-{path_counter:03d}",
                        "start_node": start_id,
                        "target_node": target_id,
                        "edge_ids": edge_ids,
                        "node_ids": node_ids,
                        "active": True,
                        "mechanism": _describe_mechanism(edge_objs),
                    }
                )
                path_counter += 1

    return results
