"""Policy comparison and CI regression detection engine for VANTAGE."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .models import SCHEMA_VERSION, load_json, resolve_bundle_path, write_json


def diff_runs(baseline_path: Path, candidate_path: Path) -> dict[str, Any]:
    """Compare candidate run against baseline run and flag security or availability regressions."""
    base = load_json(resolve_bundle_path(baseline_path))
    cand = load_json(resolve_bundle_path(candidate_path))

    base_tests = {t["test_id"]: t for t in base["tests"]}
    cand_tests = {t["test_id"]: t for t in cand["tests"]}

    newly_allowed_deny_tests: list[str] = []
    broken_approved_workflows: list[str] = []
    lost_verification_tests: list[str] = []
    regressed_identity_controls: list[str] = []

    for tid, c_test in sorted(cand_tests.items()):
        b_test = base_tests.get(tid)
        if c_test.get("observed_outcome") == "inconclusive" and (
            b_test is None
            or b_test.get("observed_outcome") != "inconclusive"
            or c_test.get("category") in {"deny_cross_zone", "approved_workflow", "identity_control"}
        ):
            lost_verification_tests.append(tid)
        if not b_test:
            continue
        if c_test["category"] == "deny_cross_zone":
            if b_test["observed_outcome"] != "allow" and c_test["observed_outcome"] == "allow":
                newly_allowed_deny_tests.append(tid)
        elif c_test["category"] == "approved_workflow":
            if b_test["passed"] and not c_test["passed"]:
                broken_approved_workflows.append(tid)
        elif (
            c_test["category"] == "identity_control"
            and b_test["passed"]
            and not c_test["passed"]
            and c_test.get("observed_outcome") != "inconclusive"
        ):
            regressed_identity_controls.append(tid)

    base_pairs = set(base["metrics"]["modeled_tier0_exposure"]["pair_list"])
    cand_pairs = set(cand["metrics"]["modeled_tier0_exposure"]["pair_list"])
    newly_exposed_pairs = sorted(cand_pairs - base_pairs)

    base_edges = {e["id"]: e for e in base["graph"]["edges"]}
    cand_edges = {e["id"]: e for e in cand["graph"]["edges"]}
    changed_edges: list[dict[str, Any]] = []
    for eid in sorted(set(base_edges) | set(cand_edges)):
        b_active = bool(base_edges.get(eid, {}).get("active", False))
        c_active = bool(cand_edges.get(eid, {}).get("active", False))
        if b_active != c_active:
            label = cand_edges.get(eid, base_edges.get(eid, {})).get("label", eid)
            changed_edges.append(
                {
                    "edge_id": eid,
                    "baseline_active": b_active,
                    "candidate_active": c_active,
                    "label": label,
                }
            )

    bm = base["metrics"]
    cm = cand["metrics"]
    metric_deltas = {
        "unexpected_cross_zone_delta": (
            cm["unexpected_cross_zone_reachability"]["unexpected_allowed"]
            - bm["unexpected_cross_zone_reachability"]["unexpected_allowed"]
        ),
        "modeled_tier0_exposed_pairs_delta": (
            cm["modeled_tier0_exposure"]["exposed_pairs"]
            - bm["modeled_tier0_exposure"]["exposed_pairs"]
        ),
        "service_preservation_pct_delta": round(
            cm["service_preservation"]["pass_rate_pct"]
            - bm["service_preservation"]["pass_rate_pct"],
            2,
        ),
        "evidence_coverage_pct_delta": round(
            cm["evidence_coverage"]["coverage_pct"]
            - bm["evidence_coverage"]["coverage_pct"],
            2,
        ),
    }

    regression = bool(
        newly_allowed_deny_tests
        or broken_approved_workflows
        or lost_verification_tests
        or regressed_identity_controls
        or newly_exposed_pairs
        or cm["unexpected_cross_zone_reachability"].get("inconclusive_count", 0) > 0
        or cm["evidence_coverage"]["coverage_pct"] < 100.0
    )

    reasons: list[str] = []
    if newly_allowed_deny_tests:
        reasons.append(f"newly allowed deny tests: {', '.join(newly_allowed_deny_tests)}")
    if lost_verification_tests:
        reasons.append(f"lost verification (inconclusive): {', '.join(lost_verification_tests)}")
    if regressed_identity_controls:
        reasons.append(f"regressed identity controls: {', '.join(regressed_identity_controls)}")
    if newly_exposed_pairs:
        reasons.append(f"newly exposed Tier-0 pairs: {', '.join(newly_exposed_pairs)}")
    if broken_approved_workflows:
        reasons.append(f"broken approved workflows: {', '.join(broken_approved_workflows)}")
    if cm["evidence_coverage"]["coverage_pct"] < 100.0:
        reasons.append(f"evidence coverage dropped to {cm['evidence_coverage']['coverage_pct']}%")

    summary = (
        f"REGRESSION DETECTED ({cand['run_id']} vs {base['run_id']}): " + "; ".join(reasons)
        if regression
        else f"NO REGRESSION ({cand['run_id']} vs {base['run_id']}): security controls and service preservation maintained."
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_utc": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "baseline_run_id": base["run_id"],
        "candidate_run_id": cand["run_id"],
        "regression_detected": regression,
        "metric_deltas": metric_deltas,
        "newly_allowed_deny_tests": newly_allowed_deny_tests,
        "broken_approved_workflows": broken_approved_workflows,
        "lost_verification_tests": lost_verification_tests,
        "regressed_identity_controls": regressed_identity_controls,
        "newly_exposed_tier0_pairs": newly_exposed_pairs,
        "changed_edges": changed_edges,
        "summary": summary,
    }


def compare_runs(run_paths: list[Path], out_dir: Path | None = None) -> dict[str, Any]:
    """Build a multi-run comparison table across Baseline and Hardened runs."""
    bundles = [load_json(resolve_bundle_path(p)) for p in run_paths]
    rows: list[dict[str, Any]] = []
    for b in bundles:
        m = b["metrics"]
        rows.append(
            {
                "run_id": b["run_id"],
                "run_label": b["run_label"],
                "evidence_mode": b["evidence_mode"],
                "network_policy": b["policy_versions"]["network_policy"],
                "network_version": b["policy_versions"]["network_version"],
                "identity_policy": b["policy_versions"]["identity_policy"],
                "identity_version": b["policy_versions"]["identity_version"],
                "unexpected_allowed": m["unexpected_cross_zone_reachability"]["unexpected_allowed"],
                "total_deny_tests": m["unexpected_cross_zone_reachability"]["total_deny_tests"],
                "exposed_tier0_pairs": m["modeled_tier0_exposure"]["exposed_pairs"],
                "total_tier0_pairs": m["modeled_tier0_exposure"]["total_pairs"],
                "active_paths": m["modeled_tier0_exposure"]["active_path_count"],
                "service_pass_rate_pct": m["service_preservation"]["pass_rate_pct"],
                "evidence_coverage_pct": m["evidence_coverage"]["coverage_pct"],
            }
        )

    payload = {
        "schema_version": SCHEMA_VERSION,
        "generated_utc": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "runs": rows,
    }
    if out_dir is not None:
        write_json(out_dir / "comparison-summary.json", payload)
    return payload
