"""Shared data loading utilities and domain constants for VANTAGE."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"

CLAIM_TYPES = ("observed", "inferred", "assumed")
EDGE_TYPES = ("network_flow", "identity_permission", "control_assumption", "admin_path")
EVIDENCE_MODES = ("synthetic", "live_lab", "hybrid")
PROVENANCE_TYPES = ("synthetic_fixture", "live_lab_export", "explicit_assumption")


def find_repo_root(start: Path | None = None) -> Path:
    """Locate the repository root containing pyproject.toml and configs/."""
    cur = (start or Path.cwd()).resolve()
    for candidate in (cur, *cur.parents):
        if (candidate / "pyproject.toml").exists() and (candidate / "configs").exists():
            return candidate
    return Path(__file__).resolve().parents[2]


def load_json(path: Path) -> Any:
    """Load UTF-8 JSON from disk."""
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def write_json(path: Path, data: Any) -> None:
    """Write formatted UTF-8 JSON to disk, creating parent directories."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
        fh.write("\n")


def resolve_bundle_path(target: Path) -> Path:
    """Accept either a run directory (containing bundle.json) or a direct JSON path."""
    if target.is_dir():
        candidate = target / "bundle.json"
        if not candidate.exists():
            raise FileNotFoundError(f"Expected bundle.json inside directory: {target}")
        return candidate
    if not target.exists():
        raise FileNotFoundError(f"Run bundle not found: {target}")
    return target
