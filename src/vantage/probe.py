"""Benign network reachability probe runner for VANTAGE."""

from __future__ import annotations

import http.client
import socket
import ssl
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .models import load_json, write_json

NETWORK_PROBE_TYPES = {"tcp_connect", "http_get", "https_get"}


def _parse_ports(raw_port: int | str) -> list[int]:
    if isinstance(raw_port, int):
        return [raw_port]
    parts: list[int] = []
    for item in str(raw_port).split(","):
        item = item.strip()
        if item.isdigit():
            parts.append(int(item))
    return parts


def _parse_host_map(entries: list[str] | None) -> dict[str, tuple[str, int | None]]:
    """Parse --host-map entries like 'dmz-web01=127.0.0.1:8443' or 'dc01=10.30.30.10'."""
    mapping: dict[str, tuple[str, int | None]] = {}
    for item in entries or []:
        if "=" not in item:
            raise ValueError(f"Invalid --host-map value '{item}'; expected host=ip[:port]")
        name, target = item.split("=", 1)
        if ":" in target:
            host_ip, port_str = target.rsplit(":", 1)
            mapping[name.strip()] = (host_ip.strip(), int(port_str))
        else:
            mapping[name.strip()] = (target.strip(), None)
    return mapping


def _tcp_probe(ip: str, port: int, timeout: float) -> tuple[bool, float, str]:
    start = time.perf_counter()
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            elapsed = round((time.perf_counter() - start) * 1000.0, 2)
            return True, elapsed, "TCP handshake succeeded"
    except OSError as exc:
        elapsed = round((time.perf_counter() - start) * 1000.0, 2)
        return False, elapsed, f"{type(exc).__name__}: {exc}"


def _http_probe(ip: str, port: int, use_tls: bool, timeout: float) -> tuple[bool, float, str]:
    start = time.perf_counter()
    try:
        if use_tls:
            ctx = ssl._create_unverified_context()
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                ip, port=port, timeout=timeout, context=ctx
            )
        else:
            conn = http.client.HTTPConnection(ip, port=port, timeout=timeout)
        conn.request("GET", "/healthz")
        resp = conn.getresponse()
        body = resp.read(128).decode("utf-8", errors="replace").strip()
        conn.close()
        elapsed = round((time.perf_counter() - start) * 1000.0, 2)
        return 200 <= resp.status < 500, elapsed, f"HTTP {resp.status}: {body[:60]}"
    except Exception as exc:
        elapsed = round((time.perf_counter() - start) * 1000.0, 2)
        return False, elapsed, f"{type(exc).__name__}: {exc}"


def run_probes(
    matrix_path: Path,
    run_id: str,
    source_filter: str | None = None,
    host_map_entries: list[str] | None = None,
    timeout: float = 1.5,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Execute benign TCP/HTTP probes from the test matrix and record timestamped outcomes."""
    matrix = load_json(matrix_path)
    host_map = _parse_host_map(host_map_entries)
    results: list[dict[str, Any]] = []

    for test in matrix.get("tests", []):
        if test.get("probe_type") not in NETWORK_PROBE_TYPES:
            continue
        if source_filter and test.get("source") != source_filter:
            continue

        dst_name = test["destination"]
        target_ip = test["destination_ip"]
        ports = _parse_ports(test["port"])
        override = host_map.get(dst_name)
        if override:
            target_ip = override[0]
            if override[1] is not None:
                ports = [override[1]]

        ts = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        if dry_run:
            results.append(
                {
                    "test_id": test["test_id"],
                    "run_id": run_id,
                    "timestamp_utc": ts,
                    "source": test["source"],
                    "destination": dst_name,
                    "target_ip": target_ip,
                    "ports": ports,
                    "probe_type": test["probe_type"],
                    "expected_outcome": test["expected_outcome"],
                    "observed_outcome": "inconclusive",
                    "detail": "dry_run enabled; no packets transmitted",
                    "latency_ms": 0.0,
                }
            )
            continue

        port_details: list[str] = []
        any_allowed = False
        latencies: list[float] = []
        for port in ports:
            if test["probe_type"] == "https_get":
                ok, ms, detail = _http_probe(target_ip, port, use_tls=True, timeout=timeout)
            elif test["probe_type"] == "http_get":
                ok, ms, detail = _http_probe(target_ip, port, use_tls=False, timeout=timeout)
            else:
                ok, ms, detail = _tcp_probe(target_ip, port, timeout=timeout)
            latencies.append(ms)
            port_details.append(f"{port}/tcp -> {detail}")
            if ok:
                any_allowed = True

        # Without a matching fw01 log record, a failed/timed-out probe cannot distinguish
        # firewall denial from a closed target listener or routing issue.
        observed = "allow" if any_allowed else "inconclusive"
        detail_msg = "; ".join(port_details)
        if not any_allowed:
            detail_msg += " (no connection succeeded; inconclusive pending fw01 log confirmation)"
        results.append(
            {
                "test_id": test["test_id"],
                "run_id": run_id,
                "timestamp_utc": ts,
                "source": test["source"],
                "destination": dst_name,
                "target_ip": target_ip,
                "ports": ports,
                "probe_type": test["probe_type"],
                "expected_outcome": test["expected_outcome"],
                "observed_outcome": observed,
                "detail": detail_msg,
                "latency_ms": round(max(latencies) if latencies else 0.0, 2),
            }
        )

    return {
        "schema_version": "1.0.0",
        "run_id": run_id,
        "generated_utc": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "source_filter": source_filter,
        "results": results,
    }


def write_probe_output(output_path: Path, payload: dict[str, Any]) -> None:
    """Persist structured probe results JSON."""
    write_json(output_path, payload)
