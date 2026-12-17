"""Generate explicitly labeled synthetic raw telemetry fixtures for VANTAGE Runs A-E."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNS_DIR = ROOT / "runs"


def _fw_log_lines(network_mode: str, ts_prefix: str) -> str:
    """Build realistic nftables/kernel log lines for fw01."""
    net_base = network_mode in {"baseline", "drift_dmz_corp"}
    t01_allow = network_mode in {"baseline", "drift_dmz_corp"}
    t02_to_06_allow = network_mode == "baseline"

    lines = [
        f"{ts_prefix}01Z fw01 kernel: [VANTAGE-{'ALLOW' if t01_allow else 'DENY'} {'FW-DMZ-ALLOW-CORP-OPS' if t01_allow else 'FW-DMZ-DENY-CORP'}] TEST=T-01 IN=eth1-dmz OUT={'eth2-corp' if t01_allow else 'NONE'} SRC=10.10.10.10 DST=10.20.20.20 PROTO=TCP DPT=445",
        f"{ts_prefix}02Z fw01 kernel: [VANTAGE-{'ALLOW' if t02_to_06_allow else 'DENY'} {'FW-DMZ-ALLOW-T0-LEGACY' if t02_to_06_allow else 'FW-DMZ-DENY-T0'}] TEST=T-02 IN=eth1-dmz OUT={'eth3-tier0' if t02_to_06_allow else 'NONE'} SRC=10.10.10.10 DST=10.30.30.20 PROTO=TCP DPT=135",
        f"{ts_prefix}03Z fw01 kernel: [VANTAGE-{'ALLOW' if t02_to_06_allow else 'DENY'} {'FW-DMZ-ALLOW-T0-LEGACY' if t02_to_06_allow else 'FW-DMZ-DENY-T0'}] TEST=T-03 IN=eth1-dmz OUT={'eth3-tier0' if t02_to_06_allow else 'NONE'} SRC=10.10.10.10 DST=10.30.30.10 PROTO=TCP DPT=389",
        f"{ts_prefix}04Z fw01 kernel: [VANTAGE-{'ALLOW' if t02_to_06_allow else 'DENY'} {'FW-CORP-ALLOW-T0-ADMIN-ANY' if t02_to_06_allow else 'FW-CORP-DENY-T0-ADMIN'}] TEST=T-04 IN=eth2-corp OUT={'eth3-tier0' if t02_to_06_allow else 'NONE'} SRC=10.20.20.20 DST=10.30.30.10 PROTO=TCP DPT=3389",
        f"{ts_prefix}05Z fw01 kernel: [VANTAGE-{'ALLOW' if t02_to_06_allow else 'DENY'} {'FW-CORP-ALLOW-T0-ADMIN-ANY' if t02_to_06_allow else 'FW-CORP-DENY-T0-ADMIN'}] TEST=T-05 IN=eth2-corp OUT={'eth3-tier0' if t02_to_06_allow else 'NONE'} SRC=10.20.20.20 DST=10.30.30.20 PROTO=TCP DPT=5985",
        f"{ts_prefix}06Z fw01 kernel: [VANTAGE-{'ALLOW' if t02_to_06_allow else 'DENY'} {'FW-DMZ-ALLOW-EXT-EGRESS' if t02_to_06_allow else 'FW-DMZ-DENY-EXT-EGRESS'}] TEST=T-06 IN=eth1-dmz OUT={'eth0-ext' if t02_to_06_allow else 'NONE'} SRC=10.10.10.10 DST=198.51.100.20 PROTO=TCP DPT=443",
        f"{ts_prefix}07Z fw01 kernel: [VANTAGE-ALLOW FW-EXT-ALLOW-DMZ-WEB] TEST=T-07 IN=eth0-ext OUT=eth1-dmz SRC=198.51.100.20 DST=10.10.10.10 PROTO=TCP DPT=443",
        f"{ts_prefix}08Z fw01 kernel: [VANTAGE-ALLOW FW-CORP-ALLOW-DC-ADDS] TEST=T-08 IN=eth2-corp OUT=eth3-tier0 SRC=10.20.20.20 DST=10.30.30.10 PROTO=TCP DPT=88",
        f"{ts_prefix}09Z fw01 kernel: [VANTAGE-ALLOW FW-CORP-ALLOW-DC-ADDS] TEST=T-09 IN=eth2-corp OUT=eth3-tier0 SRC=10.20.20.20 DST=10.30.30.10 PROTO=TCP DPT=445",
        f"{ts_prefix}10Z fw01 kernel: [VANTAGE-ALLOW FW-CORP-ALLOW-CA-ENROLL] TEST=T-10 IN=eth2-corp OUT=eth3-tier0 SRC=10.20.20.20 DST=10.30.30.20 PROTO=TCP DPT=135",
        f"{ts_prefix}11Z fw01 kernel: [VANTAGE-ALLOW FW-PAW-ALLOW-T0-ADMIN] TEST=T-11 IN=eth4-mgmt OUT=eth3-tier0 SRC=10.99.0.10 DST=10.30.30.10 PROTO=TCP DPT=5986",
        f"{ts_prefix}12Z fw01 kernel: [VANTAGE-ALLOW FW-ALLOW-LOG-FORWARD] TEST=T-12 IN=eth1-dmz OUT=eth4-mgmt SRC=10.10.10.10 DST=10.99.0.20 PROTO=TCP DPT=6514",
    ]
    _ = net_base
    return "\n".join(lines) + "\n"


def _probe_payload(run_id: str, network_mode: str, ts: str) -> dict:
    t01 = "allow" if network_mode in {"baseline", "drift_dmz_corp"} else "deny"
    t02_to_06 = "allow" if network_mode == "baseline" else "deny"
    results = [
        {"test_id": "T-01", "run_id": run_id, "timestamp_utc": ts, "source": "dmz-web01", "destination": "corp-wks01", "target_ip": "10.20.20.20", "ports": [445, 3389, 5985], "probe_type": "tcp_connect", "expected_outcome": "deny", "observed_outcome": t01, "detail": "synthetic fixture probe", "latency_ms": 1.4},
        {"test_id": "T-02", "run_id": run_id, "timestamp_utc": ts, "source": "dmz-web01", "destination": "ca01", "target_ip": "10.30.30.20", "ports": [135, 445], "probe_type": "tcp_connect", "expected_outcome": "deny", "observed_outcome": t02_to_06, "detail": "synthetic fixture probe", "latency_ms": 1.6},
        {"test_id": "T-03", "run_id": run_id, "timestamp_utc": ts, "source": "dmz-web01", "destination": "dc01", "target_ip": "10.30.30.10", "ports": [389, 445], "probe_type": "tcp_connect", "expected_outcome": "deny", "observed_outcome": t02_to_06, "detail": "synthetic fixture probe", "latency_ms": 1.5},
        {"test_id": "T-04", "run_id": run_id, "timestamp_utc": ts, "source": "corp-wks01", "destination": "dc01", "target_ip": "10.30.30.10", "ports": [3389, 5985], "probe_type": "tcp_connect", "expected_outcome": "deny", "observed_outcome": t02_to_06, "detail": "synthetic fixture probe", "latency_ms": 1.2},
        {"test_id": "T-05", "run_id": run_id, "timestamp_utc": ts, "source": "corp-wks01", "destination": "ca01", "target_ip": "10.30.30.20", "ports": [3389, 5985], "probe_type": "tcp_connect", "expected_outcome": "deny", "observed_outcome": t02_to_06, "detail": "synthetic fixture probe", "latency_ms": 1.3},
        {"test_id": "T-06", "run_id": run_id, "timestamp_utc": ts, "source": "dmz-web01", "destination": "ext-client", "target_ip": "198.51.100.20", "ports": [443, 8443], "probe_type": "tcp_connect", "expected_outcome": "deny", "observed_outcome": t02_to_06, "detail": "synthetic fixture probe", "latency_ms": 1.7},
        {"test_id": "T-07", "run_id": run_id, "timestamp_utc": ts, "source": "ext-client", "destination": "dmz-web01", "target_ip": "10.10.10.10", "ports": [443], "probe_type": "https_get", "expected_outcome": "allow", "observed_outcome": "allow", "detail": "HTTP 200 OK from dmz-web01 /healthz", "latency_ms": 4.2},
        {"test_id": "T-12", "run_id": run_id, "timestamp_utc": ts, "source": "fw01", "destination": "log01", "target_ip": "10.99.0.20", "ports": [6514], "probe_type": "tcp_connect", "expected_outcome": "allow", "observed_outcome": "allow", "detail": "TCP handshake succeeded to log01:6514", "latency_ms": 0.9},
    ]
    return {"schema_version": "1.0.0", "run_id": run_id, "generated_utc": ts, "results": results}


def _certutil_template_text(identity_mode: str) -> str:
    if identity_mode == "baseline":
        return """Template: Vantage-UserAuth
  cn = Vantage-UserAuth
  displayName = VANTAGE User Authentication
  msPKI-Certificate-Name-Flag = 0x00000001
    CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT
  msPKI-Enrollment-Flag = 0x00000000
  pKIExtendedKeyUsage = 1.3.6.1.5.5.7.3.2
    Client Authentication (1.3.6.1.5.5.7.3.2)
  DACL:
    Allow Enroll CORP\\Domain Users
    Allow Full Control CORP\\Domain Admins
"""
    return """Template: Vantage-UserAuth
  cn = Vantage-UserAuth
  displayName = VANTAGE User Authentication
  msPKI-Certificate-Name-Flag = 0x80000000
    CT_FLAG_SUBJECT_REQUIRE_DIRECTORY_PATH
  msPKI-Certificate-Subject-Name-Source = DirectoryAttribute
  msPKI-Enrollment-Flag = 0x00000020
    CT_FLAG_AUTO_ENROLLMENT
  pKIExtendedKeyUsage = 1.3.6.1.5.5.7.3.2
    Client Authentication (1.3.6.1.5.5.7.3.2)
  DACL:
    Allow Enroll CORP\\Enroll-AuthorizedUsers
    Allow Full Control CORP\\Domain Admins
"""


def _acl_payload(identity_mode: str) -> dict:
    if identity_mode == "baseline":
        return {
            "target_dn": "OU=Tier0,DC=corp,DC=vantage,DC=local",
            "overbroad_aces": [
                {
                    "principal": "CORP\\Corp-Support",
                    "rights": ["WriteDacl", "GenericWrite"],
                    "inherited": False,
                    "scope": "Descendant Group and GPO link objects",
                }
            ],
        }
    return {
        "target_dn": "OU=Tier0,DC=corp,DC=vantage,DC=local",
        "overbroad_aces": [],
    }


def _gpo_payload(identity_mode: str) -> dict:
    if identity_mode == "baseline":
        return {
            "gpo_name": "GPO-Tier0-Logon-Isolation",
            "linked": False,
            "target_ou": "OU=Workstations,DC=corp,DC=vantage,DC=local",
            "deny_interactive_logon_on_wks": [],
            "deny_rdp_logon_on_wks": [],
            "protected_users_enforced": False,
        }
    return {
        "gpo_name": "GPO-Tier0-Logon-Isolation",
        "linked": True,
        "target_ou": "OU=Workstations,DC=corp,DC=vantage,DC=local",
        "deny_interactive_logon_on_wks": ["CORP\\Domain Admins", "CORP\\Enterprise Admins", "CORP\\t0-admin"],
        "deny_rdp_logon_on_wks": ["CORP\\Domain Admins", "CORP\\Enterprise Admins", "CORP\\t0-admin"],
        "protected_users_enforced": True,
    }


def _events_payload(identity_mode: str, ts: str) -> dict:
    ca_miller_status = "issued" if identity_mode == "baseline" else "denied"
    return {
        "events": [
            {"event_id": 4768, "host": "dc01.corp.vantage.local", "timestamp_utc": ts, "account": "CORP\\j.miller", "ticket_options": "0x40810010", "encryption_type": "0x12 (AES256-CTS)", "result": "0x0", "summary": "Kerberos TGT (AS-REQ) issued to corp-wks01"},
            {"event_id": 4769, "host": "dc01.corp.vantage.local", "timestamp_utc": ts, "account": "CORP\\j.miller", "service_name": "cifs/dc01.corp.vantage.local", "encryption_type": "0x12 (AES256-CTS)", "result": "0x0", "summary": "Kerberos service ticket (TGS-REQ) for SYSVOL GPO read"},
            {"event_id": 4624, "host": "dc01.corp.vantage.local", "timestamp_utc": ts, "account": "CORP\\j.miller", "logon_type": 3, "source_ip": "10.20.20.20", "summary": "Network logon authenticated cleanly"},
        ],
        "ca_events": [
            {"event_id": 4887, "host": "ca01.corp.vantage.local", "timestamp_utc": ts, "requester": "CORP\\enroll-valid", "template": "Vantage-UserAuth", "subject": "CN=enroll-valid,OU=Corporate,DC=corp,DC=vantage,DC=local", "status": "issued"},
            {"event_id": 4886 if ca_miller_status == "denied" else 4887, "host": "ca01.corp.vantage.local", "timestamp_utc": ts, "requester": "CORP\\j.miller", "template": "Vantage-UserAuth", "subject": "CN=t0-admin (test verification)", "status": ca_miller_status},
        ],
    }


def _pcap_payload(network_mode: str) -> dict:
    dmz_corp_verdict = "FORWARDED" if network_mode in {"baseline", "drift_dmz_corp"} else "DROPPED_AT_INGRESS_BOUNDARY"
    dmz_t0_verdict = "FORWARDED" if network_mode == "baseline" else "DROPPED_AT_INGRESS_BOUNDARY"
    return {
        "capture_host": "fw01.vantage.local",
        "traces": [
            {
                "trace_id": "TRACE-EXT-WEB",
                "flow": "ext-client -> dmz-web01 (HTTPS 443)",
                "src_ip": "198.51.100.20",
                "dst_ip": "10.10.10.10",
                "port": 443,
                "observed_interfaces": ["eth0-ext", "eth1-dmz"],
                "matched_rule": "FW-EXT-ALLOW-DMZ-WEB",
                "verdict": "FORWARDED",
            },
            {
                "trace_id": "TRACE-DMZ-CORP",
                "flow": "dmz-web01 -> corp-wks01 (SMB 445)",
                "src_ip": "10.10.10.10",
                "dst_ip": "10.20.20.20",
                "port": 445,
                "observed_interfaces": ["eth1-dmz", "eth2-corp"] if dmz_corp_verdict == "FORWARDED" else ["eth1-dmz"],
                "matched_rule": "FW-DMZ-ALLOW-CORP-OPS" if dmz_corp_verdict == "FORWARDED" else "FW-DMZ-DENY-CORP",
                "verdict": dmz_corp_verdict,
            },
            {
                "trace_id": "TRACE-DMZ-CA",
                "flow": "dmz-web01 -> ca01 (RPC 135)",
                "src_ip": "10.10.10.10",
                "dst_ip": "10.30.30.20",
                "port": 135,
                "observed_interfaces": ["eth1-dmz", "eth3-tier0"] if dmz_t0_verdict == "FORWARDED" else ["eth1-dmz"],
                "matched_rule": "FW-DMZ-ALLOW-T0-LEGACY" if dmz_t0_verdict == "FORWARDED" else "FW-DMZ-DENY-T0",
                "verdict": dmz_t0_verdict,
            },
            {
                "trace_id": "TRACE-CORP-CA",
                "flow": "corp-wks01 -> ca01 (RPC 135 Authorized Enroll)",
                "src_ip": "10.20.20.20",
                "dst_ip": "10.30.30.20",
                "port": 135,
                "observed_interfaces": ["eth2-corp", "eth3-tier0"],
                "matched_rule": "FW-CORP-ALLOW-CA-ENROLL",
                "verdict": "FORWARDED",
            },
        ],
    }


def main() -> None:
    specs = [
        {
            "dir": "run-A-baseline",
            "run_id": "run-A-baseline",
            "run_label": "Baseline (Unsegmented Network + Baseline AD/AD CS)",
            "network_policy": "baseline",
            "network_version": "1.0.0-baseline",
            "identity_policy": "baseline",
            "identity_version": "1.0.0-baseline",
            "network_mode": "baseline",
            "identity_mode": "baseline",
            "ts": "2026-12-16T10:00:00Z",
            "ts_prefix": "2026-12-16T10:00:",
        },
        {
            "dir": "run-B-network-hardened",
            "run_id": "run-B-network-hardened",
            "run_label": "Network Hardened Only (Baseline AD/AD CS)",
            "network_policy": "hardened",
            "network_version": "1.1.0-hardened",
            "identity_policy": "baseline",
            "identity_version": "1.0.0-baseline",
            "network_mode": "hardened",
            "identity_mode": "baseline",
            "ts": "2026-12-16T11:00:00Z",
            "ts_prefix": "2026-12-16T11:00:",
        },
        {
            "dir": "run-C-identity-hardened",
            "run_id": "run-C-identity-hardened",
            "run_label": "Identity Hardened Only (Baseline Network)",
            "network_policy": "baseline",
            "network_version": "1.0.0-baseline",
            "identity_policy": "hardened",
            "identity_version": "1.1.0-hardened",
            "network_mode": "baseline",
            "identity_mode": "hardened",
            "ts": "2026-12-16T12:00:00Z",
            "ts_prefix": "2026-12-16T12:00:",
        },
        {
            "dir": "run-D-combined-hardened",
            "run_id": "run-D-combined-hardened",
            "run_label": "Combined Controls (Hardened Network + Hardened AD/AD CS)",
            "network_policy": "hardened",
            "network_version": "1.1.0-hardened",
            "identity_policy": "hardened",
            "identity_version": "1.1.0-hardened",
            "network_mode": "hardened",
            "identity_mode": "hardened",
            "ts": "2026-12-16T13:00:00Z",
            "ts_prefix": "2026-12-16T13:00:",
        },
        {
            "dir": "run-E-drift-regression",
            "run_id": "run-E-drift-regression",
            "run_label": "Post-Retest Drift Fixture (Re-introduced FW-DMZ-ALLOW-CORP-OPS)",
            "network_policy": "drift",
            "network_version": "1.1.1-drift",
            "identity_policy": "hardened",
            "identity_version": "1.1.0-hardened",
            "network_mode": "drift_dmz_corp",
            "identity_mode": "hardened",
            "ts": "2026-12-16T14:00:00Z",
            "ts_prefix": "2026-12-16T14:00:",
        },
    ]

    for s in specs:
        raw_dir = RUNS_DIR / s["dir"] / "raw"
        raw_dir.mkdir(parents=True, exist_ok=True)
        manifest = {
            "run_id": s["run_id"],
            "run_label": s["run_label"],
            "timestamp_utc": s["ts"],
            "evidence_mode": "synthetic",
            "provenance_notice": "Explicitly labeled synthetic lab fixture matching production v1 raw telemetry schema; replace raw/ exports with live VM logs and re-run `vantage ingest`.",
            "network_policy": s["network_policy"],
            "network_version": s["network_version"],
            "identity_policy": s["identity_policy"],
            "identity_version": s["identity_version"],
        }
        (raw_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        (raw_dir / "fw-flows.log").write_text(_fw_log_lines(s["network_mode"], s["ts_prefix"]), encoding="utf-8")
        (raw_dir / "probes.json").write_text(json.dumps(_probe_payload(s["run_id"], s["network_mode"], s["ts"]), indent=2) + "\n", encoding="utf-8")
        (raw_dir / "adcs-template.txt").write_text(_certutil_template_text(s["identity_mode"]), encoding="utf-8")
        (raw_dir / "ad-acls.json").write_text(json.dumps(_acl_payload(s["identity_mode"]), indent=2) + "\n", encoding="utf-8")
        (raw_dir / "gpo-settings.json").write_text(json.dumps(_gpo_payload(s["identity_mode"]), indent=2) + "\n", encoding="utf-8")
        (raw_dir / "security-events.json").write_text(json.dumps(_events_payload(s["identity_mode"], s["ts"]), indent=2) + "\n", encoding="utf-8")
        (raw_dir / "pcap-summary.json").write_text(json.dumps(_pcap_payload(s["network_mode"]), indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
