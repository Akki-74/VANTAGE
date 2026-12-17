"""Run bundle structural and semantic validator."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .graph import find_modeled_paths
from .metrics import compute_metrics
from .models import (
    CLAIM_TYPES,
    EDGE_TYPES,
    EVIDENCE_MODES,
    PROVENANCE_TYPES,
    SCHEMA_VERSION,
    find_repo_root,
    load_json,
    resolve_bundle_path,
)

REQUIRED_RUN_KEYS = (
    "schema_version",
    "run_id",
    "run_label",
    "timestamp_utc",
    "evidence_mode",
    "policy_versions",
    "starting_conditions",
    "tier0_targets",
    "tests",
    "graph",
    "metrics",
    "evidence_index",
    "findings",
)


@dataclass
class ValidationResult:
    """Validation report for a VANTAGE run bundle."""

    bundle_path: Path
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors


def _validate_with_optional_jsonschema(bundle: dict[str, Any], errors: list[str]) -> None:
    """Run jsonschema Draft 2020-12 validation when jsonschema is installed."""
    try:
        import jsonschema  # type: ignore[import-untyped]
    except ImportError:
        return
    schema_path = find_repo_root() / "schemas" / "vantage-run.v1.schema.json"
    if not schema_path.exists():
        return
    schema = load_json(schema_path)
    validator = jsonschema.Draft202012Validator(schema)
    for err in sorted(validator.iter_errors(bundle), key=lambda item: list(item.path)):
        loc = ".".join(str(p) for p in err.path) or "<root>"
        errors.append(f"Schema error at {loc}: {err.message}")


def validate_bundle(target: Path, check_files: bool = True) -> ValidationResult:
    """Validate run bundle schema, evidence references, path computation, and metrics."""
    bundle_path = resolve_bundle_path(target)
    run_dir = bundle_path.parent
    bundle = load_json(bundle_path)
    result = ValidationResult(bundle_path=bundle_path)

    if not isinstance(bundle, dict):
        result.errors.append("Bundle root must be a JSON object.")
        return result

    for key in REQUIRED_RUN_KEYS:
        if key not in bundle:
            result.errors.append(f"Missing required top-level field: {key}")

    if bundle.get("schema_version") != SCHEMA_VERSION:
        result.errors.append(f"schema_version must be '{SCHEMA_VERSION}', got {bundle.get('schema_version')!r}")

    if bundle.get("evidence_mode") not in EVIDENCE_MODES:
        result.errors.append(f"Invalid evidence_mode: {bundle.get('evidence_mode')!r}")

    _validate_with_optional_jsonschema(bundle, result.errors)

    evidence_index = bundle.get("evidence_index", [])
    ev_map: dict[str, dict[str, Any]] = {}
    for entry in evidence_index:
        ref = entry.get("evidence_ref")
        if not ref:
            result.errors.append("evidence_index entry missing evidence_ref")
            continue
        if ref in ev_map:
            result.errors.append(f"Duplicate evidence_ref in evidence_index: {ref}")
        ev_map[ref] = entry
        if check_files and entry.get("source_type") != "modeling_assumption":
            rel_path = entry.get("file_path", "")
            if rel_path:
                candidate = (run_dir / rel_path).resolve()
                if not candidate.exists():
                    # Also allow repo-relative path
                    repo_candidate = (find_repo_root() / rel_path).resolve()
                    if not repo_candidate.exists():
                        result.errors.append(
                            f"Missing evidence file for {ref}: {rel_path} (checked {run_dir})"
                        )

    graph = bundle.get("graph", {})
    nodes = graph.get("nodes", [])
    edges = graph.get("edges", [])
    node_ids = {n.get("id") for n in nodes}

    for start in bundle.get("starting_conditions", []):
        if start.get("node_id") not in node_ids:
            result.errors.append(f"starting_condition node_id not in graph.nodes: {start.get('node_id')}")
    for target_id in bundle.get("tier0_targets", []):
        if target_id not in node_ids:
            result.errors.append(f"tier0_target not in graph.nodes: {target_id}")

    for edge in edges:
        eid = edge.get("id", "<unknown>")
        if edge.get("source") not in node_ids or edge.get("target") not in node_ids:
            result.errors.append(f"Edge {eid} references unknown node ({edge.get('source')} -> {edge.get('target')})")
        if edge.get("edge_type") not in EDGE_TYPES:
            result.errors.append(f"Edge {eid} has invalid edge_type: {edge.get('edge_type')!r}")
        if edge.get("claim_type") not in CLAIM_TYPES:
            result.errors.append(f"Edge {eid} has invalid claim_type: {edge.get('claim_type')!r}")
        if edge.get("provenance") not in PROVENANCE_TYPES:
            result.errors.append(f"Edge {eid} has invalid provenance: {edge.get('provenance')!r}")
        ev_ref = edge.get("evidence_ref", "")
        if ev_ref not in ev_map:
            result.errors.append(f"Edge {eid} references missing evidence_ref: {ev_ref!r}")

    for test in bundle.get("tests", []):
        tid = test.get("test_id", "<unknown>")
        if test.get("run_id") != bundle.get("run_id"):
            result.errors.append(f"Test {tid} run_id {test.get('run_id')!r} does not match bundle run_id")
        ev_ref = test.get("evidence_ref", "")
        if ev_ref not in ev_map:
            result.errors.append(f"Test {tid} references missing evidence_ref: {ev_ref!r}")

    # Verify modeled paths and metrics agree with solver
    if nodes and edges:
        recomputed_paths = find_modeled_paths(
            nodes=nodes,
            edges=edges,
            starting_conditions=bundle.get("starting_conditions", []),
            tier0_targets=bundle.get("tier0_targets", []),
        )
        stored_pairs = sorted(
            {
                f"{p['start_node']} -> {p['target_node']}"
                for p in graph.get("modeled_paths", [])
                if p.get("active")
            }
        )
        recomputed_pairs = sorted(
            {f"{p['start_node']} -> {p['target_node']}" for p in recomputed_paths}
        )
        if stored_pairs != recomputed_pairs:
            result.errors.append(
                f"Stored modeled_paths pairs {stored_pairs} disagree with graph solver {recomputed_pairs}"
            )

    expected_metrics = compute_metrics(bundle)
    if bundle.get("metrics") != expected_metrics:
        result.errors.append(
            "Stored metrics do not match recomputed metrics; run `vantage analyze` to refresh."
        )

    if bundle.get("metrics", {}).get("evidence_coverage", {}).get("coverage_pct") != 100.0:
        result.warnings.append("Evidence coverage is below 100% release target.")

    return result
