"""Tests for VANTAGE schemas, run bundle validation, and 4-run scorecard metrics."""

from __future__ import annotations

import copy
from pathlib import Path

import jsonschema

from vantage.models import find_repo_root, load_json, write_json
from vantage.validator import validate_bundle

ROOT = find_repo_root()


def test_test_matrix_conforms_to_schema() -> None:
    schema = load_json(ROOT / "schemas" / "vantage-test-matrix.v1.schema.json")
    matrix = load_json(ROOT / "configs" / "test-matrix.json")
    jsonschema.validate(instance=matrix, schema=schema)
    assert len(matrix["tests"]) == 17


def test_all_five_run_bundles_validate_and_match_factorial_expectations() -> None:
    run_schema = load_json(ROOT / "schemas" / "vantage-run.v1.schema.json")
    expected = {
        "run-A-baseline": (6, 9, 100.0, 100.0),
        "run-B-network-hardened": (0, 6, 100.0, 100.0),
        "run-C-identity-hardened": (6, 0, 100.0, 100.0),
        "run-D-combined-hardened": (0, 0, 100.0, 100.0),
        "run-E-drift-regression": (1, 0, 100.0, 100.0),
    }
    for run_id, (unexp, exposed, svc_pct, cov_pct) in expected.items():
        run_dir = ROOT / "runs" / run_id
        res = validate_bundle(run_dir)
        assert res.ok, f"{run_id} failed validation: {res.errors}"
        bundle = load_json(run_dir / "bundle.json")
        jsonschema.validate(instance=bundle, schema=run_schema)
        assert bundle["evidence_mode"] == "synthetic"
        m = bundle["metrics"]
        assert m["unexpected_cross_zone_reachability"]["unexpected_allowed"] == unexp
        assert m["modeled_tier0_exposure"]["exposed_pairs"] == exposed
        assert m["service_preservation"]["pass_rate_pct"] == svc_pct
        assert m["evidence_coverage"]["coverage_pct"] == cov_pct


def test_validator_catches_missing_evidence_ref_and_stale_metrics(tmp_path: Path) -> None:
    bundle = copy.deepcopy(load_json(ROOT / "runs" / "run-D-combined-hardened" / "bundle.json"))
    bundle["graph"]["edges"][0]["evidence_ref"] = "EV-DOES-NOT-EXIST"
    bundle["metrics"]["service_preservation"]["pass_rate_pct"] = 42.0
    bad_path = tmp_path / "bundle.json"
    write_json(bad_path, bundle)

    res = validate_bundle(bad_path, check_files=False)
    assert not res.ok
    joined = "\n".join(res.errors)
    assert "EV-DOES-NOT-EXIST" in joined
    assert "metrics do not match" in joined
