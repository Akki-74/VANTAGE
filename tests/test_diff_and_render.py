"""Tests for regression diffing, CLI exit codes, and full portfolio rendering."""

from __future__ import annotations

import copy
from pathlib import Path

import jsonschema

from vantage.cli import main as cli_main
from vantage.diff import diff_runs
from vantage.graph import find_modeled_paths
from vantage.metrics import compute_metrics
from vantage.models import find_repo_root, load_json, write_json
from vantage.render import render_portfolio

ROOT = find_repo_root()


def test_diff_detects_network_drift_and_cli_exits_2() -> None:
    diff_schema = load_json(ROOT / "schemas" / "vantage-diff.v1.schema.json")
    diff = diff_runs(
        ROOT / "runs" / "run-D-combined-hardened",
        ROOT / "runs" / "run-E-drift-regression",
    )
    jsonschema.validate(instance=diff, schema=diff_schema)
    assert diff["regression_detected"] is True
    assert diff["newly_allowed_deny_tests"] == ["T-01"]
    assert diff["metric_deltas"]["unexpected_cross_zone_delta"] == 1

    rc_fail = cli_main(
        [
            "diff",
            str(ROOT / "runs" / "run-D-combined-hardened"),
            str(ROOT / "runs" / "run-E-drift-regression"),
            "--fail-on-regression",
        ]
    )
    assert rc_fail == 2

    rc_pass = cli_main(
        [
            "diff",
            str(ROOT / "runs" / "run-D-combined-hardened"),
            str(ROOT / "runs" / "run-D-combined-hardened"),
            "--fail-on-regression",
        ]
    )
    assert rc_pass == 0


def test_diff_flags_inconclusive_lost_verification_and_exits_2(tmp_path: Path) -> None:
    diff_schema = load_json(ROOT / "schemas" / "vantage-diff.v1.schema.json")
    cand = copy.deepcopy(load_json(ROOT / "runs" / "run-D-combined-hardened" / "bundle.json"))
    for t in cand["tests"]:
        if t["test_id"] == "T-01":
            t["observed_outcome"] = "inconclusive"
            t["passed"] = False
            t["rule_id"] = None
    cand["metrics"] = compute_metrics(cand)
    cand_path = tmp_path / "inconclusive-cand.json"
    write_json(cand_path, cand)

    diff = diff_runs(ROOT / "runs" / "run-D-combined-hardened", cand_path)
    jsonschema.validate(instance=diff, schema=diff_schema)
    assert diff["regression_detected"] is True
    assert diff["lost_verification_tests"] == ["T-01"]

    rc = cli_main(
        [
            "diff",
            str(ROOT / "runs" / "run-D-combined-hardened"),
            str(cand_path),
            "--fail-on-regression",
        ]
    )
    assert rc == 2


def test_diff_detects_identity_adcs_regression(tmp_path: Path) -> None:
    drifted = copy.deepcopy(load_json(ROOT / "runs" / "run-D-combined-hardened" / "bundle.json"))
    for edge in drifted["graph"]["edges"]:
        if edge["id"] in {"E09", "E10"}:
            edge["active"] = True
    drifted["graph"]["modeled_paths"] = find_modeled_paths(
        drifted["graph"]["nodes"],
        drifted["graph"]["edges"],
        drifted["starting_conditions"],
        drifted["tier0_targets"],
    )
    drifted["metrics"] = compute_metrics(drifted)
    drift_path = tmp_path / "id-drift.json"
    write_json(drift_path, drifted)

    diff = diff_runs(ROOT / "runs" / "run-D-combined-hardened", drift_path)
    assert diff["regression_detected"] is True
    assert diff["metric_deltas"]["modeled_tier0_exposed_pairs_delta"] == 3
    assert len(diff["newly_exposed_tier0_pairs"]) == 3


def test_render_handles_live_run_names_and_nonzero_final_findings(tmp_path: Path) -> None:
    source_names = [
        ("run-A-baseline", "live-run-A"),
        ("run-B-network-hardened", "live-run-B"),
        ("run-C-identity-hardened", "live-run-C"),
        ("run-D-combined-hardened", "live-run-D"),
    ]
    run_paths: list[Path] = []
    for src_name, live_name in source_names:
        b = copy.deepcopy(load_json(ROOT / "runs" / src_name / "bundle.json"))
        b["run_id"] = live_name
        b["evidence_mode"] = "live_lab"
        for t in b["tests"]:
            t["run_id"] = live_name
        if live_name == "live-run-D":
            # Simulate 1 unexpected allowed flow remaining in candidate live Run D
            for t in b["tests"]:
                if t["test_id"] == "T-01":
                    t["observed_outcome"] = "allow"
                    t["passed"] = False
                    t["rule_id"] = "FW-DMZ-ALLOW-CORP-OPS"
            b["metrics"] = compute_metrics(b)
        p = tmp_path / live_name / "bundle.json"
        write_json(p, b)
        run_paths.append(p)

    out_dir = tmp_path / "dist-live"
    render_portfolio(
        run_paths=run_paths,
        out_dir=out_dir,
        topology_path=ROOT / "configs" / "topology.json",
        flow_matrix_path=ROOT / "configs" / "allowed-flow-matrix.json",
    )

    dossier = (out_dir / "segmentation-and-routing-dossier.md").read_text(encoding="utf-8")
    assert "live-run-A (baseline/baseline)" in dossier
    assert "live-run-D (hardened/hardened)" in dossier
    assert "| - | - | - | - |" not in dossier
    assert "allow (`FW-DMZ-ALLOW-CORP-OPS`)" in dossier

    report = (out_dir / "enterprise-pentest-and-remediation-report.md").read_text(encoding="utf-8")
    assert "**1/6 unexpected cross-zone flows**" in report
    assert "did not achieve full remediation" in report
    assert "**0/6 unexpected cross-zone flows**" not in report


def test_demo_renders_complete_offline_portfolio(tmp_path: Path) -> None:
    out_dir = tmp_path / "dist"
    rc = cli_main(["demo", "--out", str(out_dir)])
    assert rc == 0

    expected_files = {
        "index.html",
        "attack-path-baseline-vs-hardened.svg",
        "architecture-zones-and-tiers.svg",
        "routing-packet-trace.svg",
        "attack-path-graphs.mmd",
        "architecture-zones-and-tiers.mmd",
        "segmentation-and-routing-dossier.md",
        "enterprise-pentest-and-remediation-report.md",
        "evidence-index.md",
        "evidence-index.json",
        "comparison-summary.json",
        "regression-diff.json",
        "release-manifest.json",
    }
    actual_files = {p.name for p in out_dir.iterdir() if p.is_file()}
    assert expected_files.issubset(actual_files)
    html_text = (out_dir / "index.html").read_text(encoding="utf-8")
    assert "run-A-baseline" in html_text
    assert "run-D-combined-hardened" in html_text
    assert "https://cdn." not in html_text
