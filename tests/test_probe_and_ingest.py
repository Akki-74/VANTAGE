"""Tests for benign TCP/HTTP probe runner and raw lab log ingestion."""

from __future__ import annotations

import http.server
import threading
from pathlib import Path

from vantage.ingest import ingest_raw_run, parse_certutil_template_text, parse_firewall_log
from vantage.models import find_repo_root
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

    # Reserve a guaranteed closed ephemeral port
    probe_sock = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HealthHandler)
    closed_port = probe_sock.server_address[1]
    probe_sock.server_close()

    try:
        # Convert T-07 temporarily in-memory via host_map using http_get vs https_get
        # We test tcp_connect on T-01 (closed -> deny) and T-12 (open -> allow)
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
        assert by_id["T-01"]["observed_outcome"] == "deny"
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
