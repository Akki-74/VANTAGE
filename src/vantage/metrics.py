"""Scorecard metric calculation for VANTAGE run bundles."""

from __future__ import annotations

from typing import Any

from .models import CLAIM_TYPES


def compute_metrics(bundle: dict[str, Any]) -> dict[str, Any]:
    """Compute the four VANTAGE scorecard metrics from tests, graph edges, and modeled paths."""
    tests = bundle.get("tests", [])
    deny_tests = [t for t in tests if t.get("category") == "deny_cross_zone"]
    unexpected = [t for t in deny_tests if t.get("observed_outcome") == "allow"]
    inconclusive = [t for t in deny_tests if t.get("observed_outcome") == "inconclusive"]
    matched_rules = sorted(
        {str(t["rule_id"]) for t in unexpected if t.get("rule_id")}
    )

    approved = [t for t in tests if t.get("category") == "approved_workflow"]
    approved_passed = [t for t in approved if bool(t.get("passed"))]
    pass_rate = round((len(approved_passed) / len(approved) * 100.0) if approved else 0.0, 2)

    starts = [s["node_id"] for s in bundle.get("starting_conditions", [])]
    targets = list(bundle.get("tier0_targets", []))
    total_pairs = len(starts) * len(targets)

    active_paths = [p for p in bundle.get("graph", {}).get("modeled_paths", []) if p.get("active")]
    exposed_pairs_set = sorted({f"{p['start_node']} -> {p['target_node']}" for p in active_paths})

    edges = bundle.get("graph", {}).get("edges", [])
    by_claim = {claim: 0 for claim in CLAIM_TYPES}
    labeled_count = 0
    for edge in edges:
        claim = edge.get("claim_type")
        ev_ref = edge.get("evidence_ref")
        if claim in by_claim and isinstance(ev_ref, str) and ev_ref.strip():
            labeled_count += 1
            by_claim[claim] += 1

    coverage_pct = round((labeled_count / len(edges) * 100.0) if edges else 0.0, 2)

    return {
        "unexpected_cross_zone_reachability": {
            "unexpected_allowed": len(unexpected),
            "total_deny_tests": len(deny_tests),
            "inconclusive_count": len(inconclusive),
            "matched_rules": matched_rules,
        },
        "modeled_tier0_exposure": {
            "exposed_pairs": len(exposed_pairs_set),
            "total_pairs": total_pairs,
            "active_path_count": len(active_paths),
            "pair_list": exposed_pairs_set,
        },
        "service_preservation": {
            "passed": len(approved_passed),
            "total": len(approved),
            "pass_rate_pct": pass_rate,
        },
        "evidence_coverage": {
            "labeled_edges": labeled_count,
            "total_edges": len(edges),
            "coverage_pct": coverage_pct,
            "by_claim_type": by_claim,
        },
    }
