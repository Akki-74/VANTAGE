"""Command-line interface for the VANTAGE standalone lab toolkit."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from .diff import compare_runs, diff_runs
from .graph import find_modeled_paths
from .ingest import ingest_raw_run
from .metrics import compute_metrics
from .models import find_repo_root, load_json, resolve_bundle_path, write_json
from .probe import run_probes, write_probe_output
from .render import render_portfolio
from .validator import validate_bundle


def _cmd_validate(args: argparse.Namespace) -> int:
    had_error = False
    for target_str in args.targets:
        res = validate_bundle(Path(target_str), check_files=not args.skip_file_check)
        status = "PASS" if res.ok else "FAIL"
        print(f"[{status}] {res.bundle_path}")
        for w in res.warnings:
            print(f"  WARN: {w}")
        for e in res.errors:
            print(f"  ERROR: {e}")
        if not res.ok:
            had_error = True
    return 1 if had_error else 0


def _cmd_analyze(args: argparse.Namespace) -> int:
    bundle_path = resolve_bundle_path(Path(args.target))
    bundle = load_json(bundle_path)
    bundle["graph"]["modeled_paths"] = find_modeled_paths(
        nodes=bundle["graph"]["nodes"],
        edges=bundle["graph"]["edges"],
        starting_conditions=bundle["starting_conditions"],
        tier0_targets=bundle["tier0_targets"],
    )
    bundle["metrics"] = compute_metrics(bundle)
    write_json(bundle_path, bundle)
    print(json.dumps(bundle["metrics"], indent=2))
    return 0


def _cmd_probe(args: argparse.Namespace) -> int:
    repo = find_repo_root()
    matrix_path = Path(args.matrix) if args.matrix else repo / "configs" / "test-matrix.json"
    payload = run_probes(
        matrix_path=matrix_path,
        run_id=args.run_id,
        source_filter=args.source,
        host_map_entries=args.host_map,
        timeout=args.timeout,
        dry_run=args.dry_run,
    )
    write_probe_output(Path(args.out), payload)
    print(f"Wrote {len(payload['results'])} probe result(s) to {args.out}")
    return 0


def _cmd_ingest(args: argparse.Namespace) -> int:
    bundle = ingest_raw_run(Path(args.raw_dir), Path(args.out))
    res = validate_bundle(Path(args.out))
    if not res.ok:
        for e in res.errors:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1
    print(
        f"Ingested & validated {bundle['run_id']} ({bundle['evidence_mode']}) -> {Path(args.out) / 'bundle.json'}"
    )
    return 0


def _cmd_compare(args: argparse.Namespace) -> int:
    paths = [Path(p) for p in args.runs]
    out_dir = Path(args.out) if args.out else None
    payload = compare_runs(paths, out_dir=out_dir)
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    diff_payload = diff_runs(Path(args.baseline), Path(args.candidate))
    if args.out:
        write_json(Path(args.out), diff_payload)
    print(json.dumps(diff_payload, indent=2))
    if args.fail_on_regression and diff_payload["regression_detected"]:
        return 2
    return 0


def _cmd_render(args: argparse.Namespace) -> int:
    repo = find_repo_root()
    run_paths = [Path(p) for p in args.runs]
    drift_pair = (Path(args.drift_baseline), Path(args.drift_candidate)) if args.drift_baseline and args.drift_candidate else None
    manifest = render_portfolio(
        run_paths=run_paths,
        out_dir=Path(args.out),
        topology_path=repo / "configs" / "topology.json",
        flow_matrix_path=repo / "configs" / "allowed-flow-matrix.json",
        drift_pair=drift_pair,
    )
    print(f"Rendered {len(manifest['generated_artifacts'])} deliverable(s) to {args.out}")
    return 0


def _cmd_demo(args: argparse.Namespace) -> int:
    repo = find_repo_root()
    runs_root = repo / "runs"
    run_names = [
        "run-A-baseline",
        "run-B-network-hardened",
        "run-C-identity-hardened",
        "run-D-combined-hardened",
        "run-E-drift-regression",
    ]
    run_dirs: list[Path] = []
    for name in run_names:
        raw_dir = runs_root / name / "raw"
        out_run_dir = runs_root / name
        if raw_dir.exists():
            ingest_raw_run(raw_dir, out_run_dir)
        res = validate_bundle(out_run_dir)
        if not res.ok:
            print(f"Validation failed for {name}: {res.errors}", file=sys.stderr)
            return 1
        run_dirs.append(out_run_dir)

    drift_pair = (runs_root / "run-D-combined-hardened", runs_root / "run-E-drift-regression")
    out_dir = Path(args.out)
    manifest = render_portfolio(
        run_paths=run_dirs[:4],
        out_dir=out_dir,
        topology_path=repo / "configs" / "topology.json",
        flow_matrix_path=repo / "configs" / "allowed-flow-matrix.json",
        drift_pair=drift_pair,
    )
    print(
        f"VANTAGE demo complete: validated {len(run_dirs)} runs and rendered {len(manifest['generated_artifacts'])} portfolio artifacts to {out_dir}"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vantage",
        description="VANTAGE — Segmented Enterprise & Active Directory Attack-Path Lab CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Validate run bundle schema, evidence references, and metrics")
    p_val.add_argument("targets", nargs="+", help="Run directory or bundle.json path(s)")
    p_val.add_argument("--skip-file-check", action="store_true", help="Do not check referenced evidence files on disk")
    p_val.set_defaults(func=_cmd_validate)

    p_ana = sub.add_parser("analyze", help="Recompute modeled Tier-0 paths and scorecard metrics")
    p_ana.add_argument("target", help="Run directory or bundle.json path")
    p_ana.set_defaults(func=_cmd_analyze)

    p_probe = sub.add_parser("probe", help="Run benign TCP/HTTP connectivity probes from test-matrix.json")
    p_probe.add_argument("--run-id", required=True)
    p_probe.add_argument("--out", required=True)
    p_probe.add_argument("--matrix", help="Path to test-matrix.json")
    p_probe.add_argument("--source", help="Filter tests by source host (e.g. ext-client, dmz-web01, corp-wks01)")
    p_probe.add_argument("--host-map", action="append", help="Override target IP[:port], e.g. dmz-web01=127.0.0.1:8443")
    p_probe.add_argument("--timeout", type=float, default=1.5)
    p_probe.add_argument("--dry-run", action="store_true")
    p_probe.set_defaults(func=_cmd_probe)

    p_ing = sub.add_parser("ingest", help="Parse raw lab exports into a validated vantage-run.v1 bundle")
    p_ing.add_argument("--raw-dir", required=True)
    p_ing.add_argument("--out", required=True)
    p_ing.set_defaults(func=_cmd_ingest)

    p_cmp = sub.add_parser("compare", help="Compare multiple run bundles into a scorecard summary")
    p_cmp.add_argument("runs", nargs="+")
    p_cmp.add_argument("--out", help="Output directory for comparison-summary.json")
    p_cmp.set_defaults(func=_cmd_compare)

    p_diff = sub.add_parser("diff", help="Compare candidate run against baseline for CI policy regression checks")
    p_diff.add_argument("baseline")
    p_diff.add_argument("candidate")
    p_diff.add_argument("--out", help="Optional JSON output path")
    p_diff.add_argument("--fail-on-regression", action="store_true", help="Exit 2 when regression is detected")
    p_diff.set_defaults(func=_cmd_diff)

    p_ren = sub.add_parser("render", help="Generate SVG graphs, HTML explorer, and Markdown reports")
    p_ren.add_argument("runs", nargs="+")
    p_ren.add_argument("--out", default="dist")
    p_ren.add_argument("--drift-baseline", help="Optional baseline run for regression appendix")
    p_ren.add_argument("--drift-candidate", help="Optional candidate drift run for regression appendix")
    p_ren.set_defaults(func=_cmd_render)

    p_demo = sub.add_parser("demo", help="Validate Runs A-D (+E drift) and generate full offline portfolio in dist/")
    p_demo.add_argument("--out", default="dist")
    p_demo.set_defaults(func=_cmd_demo)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
