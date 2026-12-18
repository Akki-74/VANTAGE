"""Tests for benign TCP/HTTP probe runner, live collector helpers, and raw lab log ingestion."""

from __future__ import annotations

import http.server
import importlib.util
import json
import re
import shutil
import threading
from pathlib import Path

from vantage.ingest import ingest_raw_run, parse_certutil_template_text, parse_firewall_log
from vantage.models import find_repo_root, load_json, write_json
from vantage.probe import run_probes
from vantage.validator import validate_bundle

ROOT = find_repo_root()


class _HealthHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"status":"ok"}')

    def log_message(self, format: str, *args: object) -> None:
        return


def test_run_probes_against_local_loopback_http_and_closed_port() -> None:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HealthHandler)
    open_port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    probe_sock = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HealthHandler)
    closed_port = probe_sock.server_address[1]
    probe_sock.server_close()

    try:
        payload = run_probes(
            matrix_path=ROOT / "configs" / "test-matrix.json",
            run_id="test-loopback",
            host_map_entries=[
                f"corp-wks01=127.0.0.1:{closed_port}",
                f"log01=127.0.0.1:{open_port}",
            ],
            timeout=0.5,
        )
        by_id = {r["test_id"]: r for r in payload["results"]}
        # Closed/refused connection without fw01 log must remain inconclusive, never 'deny'
        assert by_id["T-01"]["observed_outcome"] == "inconclusive"
        assert "inconclusive" in by_id["T-01"]["detail"]
        assert by_id["T-12"]["observed_outcome"] == "allow"
    finally:
        server.shutdown()
        server.server_close()


def test_certutil_parser_distinguishes_baseline_and_hardened() -> None:
    base_txt = (ROOT / "runs" / "run-A-baseline" / "raw" / "adcs-template.txt").read_text(encoding="utf-8")
    hard_txt = (ROOT / "runs" / "run-D-combined-hardened" / "raw" / "adcs-template.txt").read_text(encoding="utf-8")

    b = parse_certutil_template_text(base_txt)
    h = parse_certutil_template_text(hard_txt)

    assert b["enrollee_supplies_subject"] is True
    assert b["client_authentication_eku"] is True
    assert "CORP\\Domain Users" in b["enrollment_principals"]

    assert h["enrollee_supplies_subject"] is False
    assert h["subject_from_directory"] is True
    assert h["enrollment_principals"] == ["CORP\\Enroll-AuthorizedUsers"]


def test_ingest_raw_run_into_temp_directory(tmp_path: Path) -> None:
    fw_records = parse_firewall_log(ROOT / "runs" / "run-D-combined-hardened" / "raw" / "fw-flows.log")
    assert len(fw_records) == 12
    assert any(r["rule_id"] == "FW-DMZ-DENY-CORP" and r["action"] == "deny" for r in fw_records)

    out_dir = tmp_path / "ingested-run-B"
    bundle = ingest_raw_run(ROOT / "runs" / "run-B-network-hardened" / "raw", out_dir)
    assert bundle["run_id"] == "run-B-network-hardened"
    res = validate_bundle(out_dir)
    assert res.ok, res.errors


def test_ingest_succeeds_without_pcap_summary_and_matches_untagged_fw_logs(tmp_path: Path) -> None:
    raw_dir = tmp_path / "raw"
    shutil.copytree(ROOT / "runs" / "run-D-combined-hardened" / "raw", raw_dir)
    (raw_dir / "pcap-summary.json").unlink()

    # Strip synthetic TEST=T-xx tags to verify real kernel nftables log matching by IP/port
    fw_text = (raw_dir / "fw-flows.log").read_text(encoding="utf-8")
    (raw_dir / "fw-flows.log").write_text(re.sub(r"TEST=T-\d+\s+", "", fw_text), encoding="utf-8")

    out_dir = tmp_path / "out"
    bundle = ingest_raw_run(raw_dir, out_dir)
    res = validate_bundle(out_dir)
    assert res.ok, res.errors
    assert bundle["metrics"]["unexpected_cross_zone_reachability"]["unexpected_allowed"] == 0
    assert bundle["metrics"]["service_preservation"]["pass_rate_pct"] == 100.0
    assert all(ev["evidence_ref"] != "EV-PCAP-TRACE" for ev in bundle["evidence_index"])


def test_ingest_keeps_missing_fw_log_and_empty_ca_events_inconclusive(tmp_path: Path) -> None:
    raw_dir = tmp_path / "raw"
    shutil.copytree(ROOT / "runs" / "run-D-combined-hardened" / "raw", raw_dir)
    # Remove fw-flows.log and empty ca_events while keeping a probe file claiming 'deny'
    (raw_dir / "fw-flows.log").unlink()
    sec = load_json(raw_dir / "security-events.json")
    sec["ca_events"] = []
    write_json(raw_dir / "security-events.json", sec)

    out_dir = tmp_path / "out"
    bundle = ingest_raw_run(raw_dir, out_dir)
    res = validate_bundle(out_dir)
    assert res.ok, res.errors

    by_id = {t["test_id"]: t for t in bundle["tests"]}
    assert by_id["T-01"]["observed_outcome"] == "inconclusive"
    assert by_id["T-01"]["rule_id"] is None
    assert by_id["T-10"]["observed_outcome"] == "inconclusive"
    assert by_id["T-13"]["observed_outcome"] == "inconclusive"

    findings = {f["finding_id"]: f for f in bundle["findings"]}
    assert findings["F-01"]["status"] == "Inconclusive"
    assert findings["F-02"]["status"] == "Inconclusive"
    assert findings["F-03"]["status"] == "Inconclusive"


def test_summarize_pcap_helper_builds_valid_pcap_summary(tmp_path: Path) -> None:
    spec = importlib.util.spec_from_file_location(
        "summarize_pcap", ROOT / "lab" / "collectors" / "summarize_pcap.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    pcap_txt_dir = tmp_path / "pcap_txt"
    pcap_txt_dir.mkdir()
    (pcap_txt_dir / "eth0-ext.txt").write_text(
        "10:00:00.100 IP 198.51.100.20.51234 > 10.10.10.10.443: tcp 0\n",
        encoding="utf-8",
    )
    (pcap_txt_dir / "eth1-dmz.txt").write_text(
        "10:00:00.101 IP 198.51.100.20.51234 > 10.10.10.10.443: tcp 0\n"
        "10:00:01.100 IP 10.10.10.10.40001 > 10.20.20.20.445: tcp 0\n",
        encoding="utf-8",
    )

    summary = mod.build_pcap_summary(
        fw_log_path=ROOT / "runs" / "run-D-combined-hardened" / "raw" / "fw-flows.log",
        pcap_txt_dir=pcap_txt_dir,
    )
    assert summary["capture_host"] == "fw01.vantage.local"
    traces = {t["trace_id"]: t for t in summary["traces"]}
    assert traces["TRACE-EXT-WEB"]["observed_interfaces"] == ["eth0-ext", "eth1-dmz"]
    assert traces["TRACE-EXT-WEB"]["verdict"] == "FORWARDED"
    assert traces["TRACE-DMZ-CORP"]["observed_interfaces"] == ["eth1-dmz"]
    assert traces["TRACE-DMZ-CORP"]["verdict"] == "DROPPED_AT_INGRESS_BOUNDARY"
    assert json.dumps(summary)
