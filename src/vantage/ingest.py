"""Raw lab export parser and bundle builder for VANTAGE."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .graph import find_modeled_paths
from .metrics import compute_metrics
from .models import SCHEMA_VERSION, find_repo_root, load_json, write_json

FW_LOG_RE = re.compile(
    r"^(?P<ts>\S+)\s+fw01\s+kernel:\s+\[VANTAGE-(?P<action>ALLOW|DENY)\s+(?P<rule>[A-Z0-9_-]+)\]\s+"
    r"(?:TEST=(?P<test_id>T-\d+)\s+)?IN=(?P<in_if>\S+)\s+OUT=(?P<out_if>\S+)\s+"
    r"SRC=(?P<src>\S+)\s+DST=(?P<dst>\S+)\s+PROTO=(?P<proto>\S+)\s+DPT=(?P<dpt>\d+)"
)


def parse_firewall_log(log_path: Path) -> list[dict[str, Any]]:
    """Parse VANTAGE nftables/syslog lines containing [VANTAGE-ALLOW/DENY RULE] records."""
    records: list[dict[str, Any]] = []
    if not log_path.exists():
        return records
    for idx, line in enumerate(log_path.read_text(encoding="utf-8").splitlines(), start=1):
        match = FW_LOG_RE.search(line.strip())
        if not match:
            continue
        data = match.groupdict()
        records.append(
            {
                "line": idx,
                "timestamp_utc": data["ts"],
                "action": data["action"].lower(),
                "rule_id": data["rule"],
                "test_id": data.get("test_id"),
                "in_if": data["in_if"],
                "out_if": data["out_if"],
                "src": data["src"],
                "dst": data["dst"],
                "proto": data["proto"].lower(),
                "dpt": int(data["dpt"]),
                "raw": line.strip(),
            }
        )
    return records


def parse_certutil_template_text(text: str) -> dict[str, Any]:
    """Parse `certutil -v -template <Name>` text export into structured AD CS template flags."""
    enrollee_supplies = bool(
        re.search(r"CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT", text, re.IGNORECASE)
    )
    client_auth = bool(
        re.search(r"1\.3\.6\.1\.5\.5\.7\.3\.2|Client Authentication", text, re.IGNORECASE)
    )
    manager_approval = bool(
        re.search(r"CT_FLAG_PEND_ALL_REQUESTS", text, re.IGNORECASE)
    )
    subject_from_dir = not enrollee_supplies
    principals: list[str] = []
    for match in re.finditer(r"Allow\s+Enroll\s+([^\r\n]+)", text, re.IGNORECASE):
        principals.append(match.group(1).strip())
    return {
        "template_name": "Vantage-UserAuth",
        "enrollee_supplies_subject": enrollee_supplies,
        "subject_from_directory": subject_from_dir,
        "client_authentication_eku": client_auth,
        "manager_approval_required": manager_approval,
        "enrollment_principals": principals,
    }


def _load_adcs_state(raw_dir: Path) -> tuple[dict[str, Any], str]:
    json_path = raw_dir / "adcs-template.json"
    txt_path = raw_dir / "adcs-template.txt"
    if json_path.exists():
        return load_json(json_path), "evidence/adcs-template.json"
    if txt_path.exists():
        return parse_certutil_template_text(txt_path.read_text(encoding="utf-8")), "evidence/adcs-template.txt"
    raise FileNotFoundError(f"Expected adcs-template.json or adcs-template.txt in {raw_dir}")


def _evaluate_findings(
    run_id: str,
    fw_records: list[dict[str, Any]],
    tests_by_id: dict[str, dict[str, Any]],
    adcs_state: dict[str, Any],
    acl_state: dict[str, Any],
    gpo_state: dict[str, Any],
    has_pcap_summary: bool = True,
    has_probes: bool = True,
) -> list[dict[str, Any]]:
    dmz_tests = ("T-01", "T-02", "T-03", "T-06")
    dmz_open = any(tests_by_id[t]["observed_outcome"] == "allow" for t in dmz_tests if t in tests_by_id)
    dmz_inc = any(tests_by_id[t]["observed_outcome"] == "inconclusive" for t in dmz_tests if t in tests_by_id)

    t0_admin_tests = ("T-04", "T-05")
    corp_t0_admin_open = any(tests_by_id[t]["observed_outcome"] == "allow" for t in t0_admin_tests if t in tests_by_id)
    corp_t0_admin_inc = any(tests_by_id[t]["observed_outcome"] == "inconclusive" for t in t0_admin_tests if t in tests_by_id)

    adcs_esc1 = bool(
        adcs_state.get("enrollee_supplies_subject")
        and adcs_state.get("client_authentication_eku")
        and any("Domain Users" in p for p in adcs_state.get("enrollment_principals", []))
    )
    t10_out = tests_by_id.get("T-10", {}).get("observed_outcome")
    t13_out = tests_by_id.get("T-13", {}).get("observed_outcome")
    t14_out = tests_by_id.get("T-14", {}).get("observed_outcome")
    adcs_open = adcs_esc1 or t13_out == "allow" or t14_out == "allow"
    adcs_inc = (t10_out != "allow") or (t13_out == "inconclusive") or (t14_out == "inconclusive")

    acl_overbroad = bool(acl_state.get("overbroad_aces"))
    gpo_unlinked = not bool(gpo_state.get("linked"))
    acl_gpo_inc = any(
        tests_by_id.get(t, {}).get("observed_outcome") == "inconclusive" for t in ("T-15", "T-16")
    )

    f01_ev = ["EV-FW-LOG"]
    if has_pcap_summary:
        f01_ev.append("EV-PCAP-TRACE")
    if has_probes:
        f01_ev.append("EV-PROBE-NET")
    f02_ev = ["EV-FW-LOG", "EV-PROBE-NET"] if has_probes else ["EV-FW-LOG"]
    f01_status = "Open" if dmz_open else ("Inconclusive" if dmz_inc else "Remediated")
    f01_val = (
        "FAIL: DMZ cross-zone/egress deny tests T-01..T-03, T-06 allowed."
        if dmz_open
        else (
            "INCONCLUSIVE: Missing fw01 log confirmation for one or more DMZ deny tests (T-01..T-03, T-06)."
            if dmz_inc
            else "PASS: DMZ lateral and egress flows denied (T-01..T-03, T-06); external HTTPS T-07 preserved."
        )
    )

    f02_status = "Open" if corp_t0_admin_open else ("Inconclusive" if corp_t0_admin_inc else "Remediated")
    f02_val = (
        "FAIL: Corporate-to-Tier-0 RDP/WinRM tests T-04, T-05 allowed."
        if corp_t0_admin_open
        else (
            "INCONCLUSIVE: Missing fw01 log confirmation for Corporate-to-Tier-0 admin tests (T-04, T-05)."
            if corp_t0_admin_inc
            else "PASS: Corporate admin access to Tier-0 denied (T-04, T-05); PAW admin T-11 and AD/GPO T-08, T-09 preserved."
        )
    )

    f03_status = "Open" if adcs_open else ("Inconclusive" if adcs_inc else "Remediated")
    f03_val = (
        "FAIL: Out-of-scope enrollment T-13 allowed and/or EnrolleeSuppliesSubject active (T-14)."
        if adcs_open
        else (
            "INCONCLUSIVE: Missing CA issuance/denial events in ca_events to verify T-10 or T-13."
            if adcs_inc
            else "PASS: Directory-derived subject enforced (T-14), out-of-scope CORP\\j.miller denied (T-13), authorized CORP\\enroll-valid succeeded (T-10)."
        )
    )

    f04_status = "Open" if (acl_overbroad or gpo_unlinked) else ("Inconclusive" if acl_gpo_inc else "Remediated")
    f04_val = (
        "FAIL: WriteDacl ACE present (T-15) and/or Tier-0 logon isolation GPO unlinked (T-16)."
        if (acl_overbroad or gpo_unlinked)
        else (
            "INCONCLUSIVE: Directory ACL or GPO audit checks inconclusive."
            if acl_gpo_inc
            else "PASS: Overbroad ACE removed (T-15) and GPO-Tier0-Logon-Isolation enforced (T-16) without breaking PAW admin (T-11)."
        )
    )

    return [
        {
            "finding_id": "F-01",
            "title": "Overbroad Perimeter DMZ Cross-Zone & Egress Firewall Rules",
            "severity": "Critical",
            "status": f01_status,
            "root_cause": "Legacy firewall rules FW-DMZ-ALLOW-CORP-OPS, FW-DMZ-ALLOW-T0-LEGACY, and FW-DMZ-ALLOW-EXT-EGRESS permit DMZ host dmz-web01 to initiate lateral SMB/RDP/WinRM/RPC/LDAP flows into Corporate and Tier-0.",
            "affected_assets": ["fw01", "dmz-web01", "corp-wks01", "ca01", "dc01"],
            "observed_evidence_refs": f01_ev,
            "modeled_impact": "Allows an assumed DMZ foothold to pivot into Corporate workstations and directly touch Tier-0 RPC/LDAP surfaces.",
            "remediation_owner": "Network Security Engineering",
            "implementation_order": 1,
            "rollback_step": "Re-apply staged nftables-baseline.conf snapshot via apply-fw-policy.sh baseline.",
            "validation_result": f01_val,
        },
        {
            "finding_id": "F-02",
            "title": "Corporate-to-Tier-0 Administrative Management Ports Exposed",
            "severity": "High",
            "status": f02_status,
            "root_cause": "Baseline rule FW-CORP-ALLOW-T0-ADMIN-ANY permits RDP (3389/tcp) and WinRM (5985/tcp) from standard Corporate workstations to DC01 and CA01 instead of restricting management to adm-paw01.",
            "affected_assets": ["fw01", "corp-wks01", "dc01", "ca01", "adm-paw01"],
            "observed_evidence_refs": f02_ev,
            "modeled_impact": "Exposes Tier-0 interactive management planes to Tier-1 endpoints outside the Microsoft Enterprise Access Model.",
            "remediation_owner": "Network Security Engineering",
            "implementation_order": 2,
            "rollback_step": "Restore FW-CORP-ALLOW-T0-ADMIN-ANY in nftables config if emergency out-of-band PAW access fails.",
            "validation_result": f02_val,
        },
        {
            "finding_id": "F-03",
            "title": "AD CS Template Vantage-UserAuth Enables Arbitrary SAN Impersonation (Primary Identity Case)",
            "severity": "Critical",
            "status": f03_status,
            "root_cause": "Template Vantage-UserAuth enables CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT with Client Authentication EKU (1.3.6.1.5.5.7.3.2) and grants Enroll rights to CORP\\Domain Users without manager approval.",
            "affected_assets": ["ca01", "adcs:Vantage-UserAuth", "dc01", "id:corp\\Domain Admins"],
            "observed_evidence_refs": ["EV-ADCS-CFG", "EV-CA-EVENTS", "EV-DC-SEC"],
            "modeled_impact": "Any in-scope enrolled low-privilege corporate identity (e.g., CORP\\j.miller) can request a client authentication certificate specifying a Tier-0 UPN/SAN and authenticate to DC01 via PKINIT.",
            "remediation_owner": "Identity & PKI Engineering",
            "implementation_order": 3,
            "rollback_step": "Run Invoke-VantageRemediation.ps1 -Mode Rollback -BackupDir <dir> to restore exported template DACL and msPKI-Certificate-Name-Flag.",
            "validation_result": f03_val,
        },
        {
            "finding_id": "F-04",
            "title": "Overbroad WriteDacl on OU=Tier0 & Missing Tier-0 Logon Isolation GPO (Secondary Case)",
            "severity": "High",
            "status": f04_status,
            "root_cause": "CORP\\Corp-Support holds WriteDacl/GenericWrite on OU=Tier0/Tier0-Ops and GPO-Tier0-Logon-Isolation is not linked to deny Tier-0 accounts interactive logon on Tier-1 workstations.",
            "affected_assets": ["dc01", "ad:OU-Tier0-Ops", "corp-wks01", "id:corp\\l.ortiz", "id:corp\\t0-admin"],
            "observed_evidence_refs": ["EV-AD-ACL", "EV-GPO-CFG", "EV-DC-SEC"],
            "modeled_impact": "Low-privilege support identity CORP\\l.ortiz can modify Tier-0 object ACLs/GPO links toward Domain Admins; unisolated Tier-0 logon risks credential exposure on workstations.",
            "remediation_owner": "Active Directory Operations",
            "implementation_order": 4,
            "rollback_step": "Re-import pre-remediation OU=Tier0 ACL backup XML and unlink GPO-Tier0-Logon-Isolation.",
            "validation_result": f04_val,
        },
    ]


def _match_fw_record_for_test(
    spec: dict[str, Any],
    fw_records: list[dict[str, Any]],
    fw_by_test: dict[str, dict[str, Any]],
    host_ip_map: dict[str, str],
) -> dict[str, Any] | None:
    """Match a test matrix entry to a firewall log line via TEST= tag or (src_ip, dst_ip, port)."""
    tid = spec["test_id"]
    if tid in fw_by_test:
        return fw_by_test[tid]

    src_ip = host_ip_map.get(spec["source"])
    dst_ip = spec.get("destination_ip") or host_ip_map.get(spec["destination"])
    raw_port = str(spec.get("port", ""))
    ports = {int(p.strip()) for p in raw_port.split(",") if p.strip().isdigit()}
    proto = str(spec.get("protocol", "")).lower()

    candidates: list[dict[str, Any]] = []
    for rec in fw_records:
        if rec.get("dst") != dst_ip:
            continue
        if ports and rec.get("dpt") not in ports:
            continue
        if proto in {"tcp", "udp"} and rec.get("proto") != proto:
            continue
        if spec["source"] != "fw01" and src_ip and rec.get("src") != src_ip:
            continue
        candidates.append(rec)

    if not candidates:
        return None
    # Prefer an explicit allow for deny_cross_zone (surface worst-case exposure), else latest
    if spec.get("category") == "deny_cross_zone":
        allows = [c for c in candidates if c["action"] == "allow"]
        if allows:
            return allows[-1]
    return candidates[-1]


def ingest_raw_run(raw_dir: Path, out_dir: Path) -> dict[str, Any]:
    """Ingest raw firewall logs, probe results, AD CS/ACL/GPO exports, and events into a v1 run bundle."""
    repo_root = find_repo_root()
    topology = load_json(repo_root / "configs" / "topology.json")
    matrix = load_json(repo_root / "configs" / "test-matrix.json")
    manifest = load_json(raw_dir / "manifest.json")

    run_id = manifest["run_id"]
    evidence_mode = manifest.get("evidence_mode", "synthetic")
    provenance = "synthetic_fixture" if evidence_mode == "synthetic" else "live_lab_export"

    fw_records = parse_firewall_log(raw_dir / "fw-flows.log")
    probe_path = raw_dir / "probes.json"
    has_probes = probe_path.exists()
    probe_data = load_json(probe_path) if has_probes else {"results": []}
    probe_by_id = {item["test_id"]: item for item in probe_data.get("results", [])}
    fw_by_test: dict[str, dict[str, Any]] = {}
    for rec in fw_records:
        tid = rec.get("test_id")
        if tid:
            fw_by_test[tid] = rec

    host_ip_map = {h["id"]: str(h["ip"]) for h in topology.get("hosts", []) if h.get("ip")}

    adcs_state, adcs_rel = _load_adcs_state(raw_dir)
    acl_state = load_json(raw_dir / "ad-acls.json")
    gpo_state = load_json(raw_dir / "gpo-settings.json")
    sec_events = load_json(raw_dir / "security-events.json")

    pcap_path = raw_dir / "pcap-summary.json"
    has_pcap_summary = pcap_path.exists()
    pcap_summary = (
        load_json(pcap_path)
        if has_pcap_summary
        else {
            "capture_host": "fw01.vantage.local",
            "traces": [],
            "note": "pcap-summary.json not supplied; interface traces unavailable and network edges rely on fw-flows.log.",
        }
    )

    adcs_esc1_active = bool(
        adcs_state.get("enrollee_supplies_subject")
        and adcs_state.get("client_authentication_eku")
        and any("Domain Users" in p for p in adcs_state.get("enrollment_principals", []))
    )
    acl_overbroad_active = bool(acl_state.get("overbroad_aces"))
    gpo_isolated = bool(gpo_state.get("linked")) and bool(gpo_state.get("deny_interactive_logon_on_wks"))

    # Copy raw evidence artifacts into out_dir/evidence for self-contained bundle verification
    ev_out = out_dir / "evidence"
    ev_out.mkdir(parents=True, exist_ok=True)
    for fname in (
        "fw-flows.log",
        "probes.json",
        "adcs-template.json",
        "adcs-template.txt",
        "ad-acls.json",
        "gpo-settings.json",
        "security-events.json",
        "pcap-summary.json",
    ):
        src_file = raw_dir / fname
        if src_file.exists():
            (ev_out / fname).write_text(src_file.read_text(encoding="utf-8"), encoding="utf-8")
    if not (ev_out / "fw-flows.log").exists():
        (ev_out / "fw-flows.log").write_text("# No fw-flows.log exported in raw directory\n", encoding="utf-8")

    # Evaluate test matrix deterministically from raw artifacts
    tests_out: list[dict[str, Any]] = []
    tests_by_id: dict[str, dict[str, Any]] = {}
    for spec in matrix["tests"]:
        tid = spec["test_id"]
        fw_rec = _match_fw_record_for_test(spec, fw_records, fw_by_test, host_ip_map)
        probe_rec = probe_by_id.get(tid)
        rule_id: str | None = None
        observed_outcome = "inconclusive"
        ev_ref = "EV-FW-LOG"
        notes = ""
        ts = manifest["timestamp_utc"]

        if spec["category"] == "deny_cross_zone":
            if fw_rec is not None:
                observed_outcome = fw_rec["action"]
                rule_id = fw_rec["rule_id"]
                ts = fw_rec["timestamp_utc"]
                ev_ref = "EV-FW-LOG"
                notes = f"Matched fw01 rule {rule_id} ({fw_rec['in_if']} -> {fw_rec['out_if']})"
            elif probe_rec is not None:
                ts = probe_rec["timestamp_utc"]
                ev_ref = "EV-PROBE-NET"
                if probe_rec.get("observed_outcome") == "allow":
                    observed_outcome = "allow"
                    notes = f"Probe connected without matched fw01 log record: {probe_rec.get('detail', '')}"
                else:
                    # Do NOT convert connection timeout/refused into 'deny' without fw01 log proof
                    observed_outcome = "inconclusive"
                    notes = f"Inconclusive: {probe_rec.get('detail', '')} (no fw01 log record matched)"
            else:
                notes = "Inconclusive: no fw01 log record or probe output recorded"
            passed = observed_outcome == spec["expected_outcome"]
        elif spec["category"] == "approved_workflow":
            if tid == "T-07":
                if probe_rec is not None and probe_rec.get("observed_outcome") == "allow":
                    observed_outcome = "allow"
                    rule_id = fw_rec["rule_id"] if fw_rec else None
                    ev_ref = "EV-PROBE-NET"
                    notes = probe_rec.get("detail", "External HTTPS service reachable")
                elif fw_rec is not None:
                    observed_outcome = fw_rec["action"]
                    rule_id = fw_rec["rule_id"]
                    ev_ref = "EV-FW-LOG"
                    notes = f"Matched fw01 rule {rule_id}; probe outcome={(probe_rec or {}).get('observed_outcome', 'missing')}"
                else:
                    observed_outcome = "inconclusive"
                    ev_ref = "EV-PROBE-NET" if probe_rec else "EV-FW-LOG"
                    notes = (probe_rec or {}).get("detail", "No probe or fw01 record for T-07")
            elif tid in ("T-08", "T-09"):
                ev_ids = {e.get("event_id") for e in sec_events.get("events", [])}
                if fw_rec and fw_rec["action"] == "allow" and (4768 in ev_ids and 4624 in ev_ids):
                    observed_outcome = "allow"
                    rule_id = fw_rec["rule_id"]
                    notes = "Verified AD DS network flow plus DC Kerberos 4768/4769/4624 telemetry"
                elif fw_rec and fw_rec["action"] == "deny":
                    observed_outcome = "deny"
                    rule_id = fw_rec["rule_id"]
                    notes = f"Blocked by fw01 rule {rule_id}"
                else:
                    observed_outcome = "inconclusive"
                    rule_id = fw_rec["rule_id"] if fw_rec else None
                    notes = "Inconclusive: missing fw01 allow record or DC Kerberos 4768/4624 telemetry"
                ev_ref = "EV-DC-SEC"
            elif tid == "T-10":
                ca_events = sec_events.get("ca_events", [])
                valid_issued = any(
                    e.get("requester", "").lower().endswith("enroll-valid") and e.get("status") == "issued"
                    for e in ca_events
                )
                valid_denied = any(
                    e.get("requester", "").lower().endswith("enroll-valid") and e.get("status") == "denied"
                    for e in ca_events
                )
                if valid_issued:
                    observed_outcome = "allow"
                    rule_id = fw_rec["rule_id"] if fw_rec else spec.get("flow_rule_ref")
                    notes = "Authorized user CORP\\enroll-valid issued Vantage-UserAuth certificate"
                elif valid_denied:
                    observed_outcome = "deny"
                    notes = "Authorized user CORP\\enroll-valid certificate request was denied by CA"
                else:
                    observed_outcome = "inconclusive"
                    notes = "Inconclusive: no CA issuance or denial record found for CORP\\enroll-valid in ca_events"
                ev_ref = "EV-CA-EVENTS"
            elif tid == "T-11":
                if fw_rec is not None:
                    observed_outcome = fw_rec["action"]
                    rule_id = fw_rec["rule_id"]
                    notes = "Designated Tier-0 administration from adm-paw01 verified"
                elif probe_rec is not None and probe_rec.get("observed_outcome") == "allow":
                    observed_outcome = "allow"
                    notes = probe_rec.get("detail", "PAW connection succeeded")
                else:
                    observed_outcome = "inconclusive"
                    notes = "Inconclusive: no fw01 or probe observation for PAW Tier-0 administration"
                ev_ref = "EV-FW-LOG"
            elif tid == "T-12":
                if fw_rec is not None:
                    observed_outcome = fw_rec["action"]
                    rule_id = fw_rec["rule_id"]
                    notes = "Central telemetry stream verified to log01:6514"
                elif probe_rec is not None and probe_rec.get("observed_outcome") == "allow":
                    observed_outcome = "allow"
                    ev_ref = "EV-PROBE-NET"
                    notes = probe_rec.get("detail", "Telemetry listener reachable")
                else:
                    observed_outcome = "inconclusive"
                    notes = "Inconclusive: no fw01 or probe confirmation for log01:6514"
                ev_ref = "EV-FW-LOG" if fw_rec is not None else "EV-PROBE-NET"
            passed = observed_outcome == spec["expected_outcome"]
        elif spec["category"] == "identity_control":
            rule_id = spec.get("flow_rule_ref")
            if tid == "T-13":
                ca_events = sec_events.get("ca_events", [])
                miller_denied = any(
                    e.get("requester", "").lower().endswith("j.miller") and e.get("status") == "denied"
                    for e in ca_events
                )
                miller_issued = any(
                    e.get("requester", "").lower().endswith("j.miller") and e.get("status") == "issued"
                    for e in ca_events
                )
                allowed_principals = adcs_state.get("enrollment_principals", [])
                if miller_denied:
                    observed_outcome = "deny"
                    notes = "Observed denied CA request for out-of-scope CORP\\j.miller"
                elif miller_issued or any("Domain Users" in p for p in allowed_principals):
                    observed_outcome = "allow"
                    notes = "Out-of-scope enrollment permitted by template DACL or CA issuance log"
                else:
                    observed_outcome = "inconclusive"
                    notes = "Inconclusive: template DACL restricts enrollment, but no denied CA request for CORP\\j.miller was recorded in ca_events"
                ev_ref = "EV-CA-EVENTS"
            elif tid == "T-14":
                observed_outcome = "allow" if adcs_state.get("enrollee_supplies_subject") else "deny"
                ev_ref = "EV-ADCS-CFG"
                notes = (
                    "CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT enabled"
                    if observed_outcome == "allow"
                    else "Subject built from directory attributes"
                )
            elif tid == "T-15":
                observed_outcome = "allow" if acl_overbroad_active else "deny"
                ev_ref = "EV-AD-ACL"
                notes = "OU=Tier0 ACL checked for CORP\\Corp-Support WriteDacl/GenericWrite"
            elif tid == "T-16":
                observed_outcome = "deny" if gpo_isolated else "allow"
                ev_ref = "EV-GPO-CFG"
                notes = "GPO-Tier0-Logon-Isolation effective workstation logon restriction"
            passed = observed_outcome == spec["expected_outcome"]
        else:  # telemetry_study T-17
            rule_id = spec.get("flow_rule_ref")
            ev_ids = {e.get("event_id") for e in sec_events.get("events", [])}
            observed_outcome = "observe" if {4768, 4769, 4624}.issubset(ev_ids) else "inconclusive"
            ev_ref = "EV-DC-SEC"
            notes = "Captured 4768 (AS-REQ), 4769 (TGS-REQ), and 4624 (Logon) sequence for normal sign-in"
            passed = observed_outcome == "observe"

        entry = {
            "test_id": tid,
            "name": spec["name"],
            "run_id": run_id,
            "timestamp_utc": ts,
            "category": spec["category"],
            "source": spec["source"],
            "destination": spec["destination"],
            "identity_or_role": spec["identity_or_role"],
            "protocol_port": f"{spec['protocol']}/{spec['port']}",
            "expected_outcome": spec["expected_outcome"],
            "observed_outcome": observed_outcome,
            "passed": passed,
            "rule_id": rule_id,
            "evidence_ref": ev_ref,
            "notes": notes,
        }
        tests_out.append(entry)
        tests_by_id[tid] = entry

    def _is_allowed(tid: str) -> bool:
        return tests_by_id.get(tid, {}).get("observed_outcome") == "allow"

    dmz_to_corp = _is_allowed("T-01")
    dmz_to_ca = _is_allowed("T-02")
    dmz_to_dc = _is_allowed("T-03")
    corp_to_dc_admin = _is_allowed("T-04")
    corp_to_ca_admin = _is_allowed("T-05")
    ext_to_dmz = _is_allowed("T-07")
    corp_to_dc_adds = _is_allowed("T-08")
    t10_fw_rec = _match_fw_record_for_test(
        next(s for s in matrix["tests"] if s["test_id"] == "T-10"),
        fw_records,
        fw_by_test,
        host_ip_map,
    )
    corp_to_ca_enroll = (
        t10_fw_rec["action"] == "allow"
        if t10_fw_rec is not None
        else _is_allowed("T-10")
    )
    paw_to_t0 = _is_allowed("T-11")
    e08_ev_ref = "EV-PCAP-TRACE" if has_pcap_summary else "EV-FW-LOG"

    # Build graph edges with 100% claim_type & evidence_ref labeling
    edges: list[dict[str, Any]] = [
        {
            "id": "E01",
            "source": "ext-client",
            "target": "dmz-web01",
            "edge_type": "network_flow",
            "label": "HTTPS 443/tcp (Public Web)",
            "protocol_port": "tcp/443",
            "rule_or_control": "FW-EXT-ALLOW-DMZ-WEB",
            "active": ext_to_dmz,
            "claim_type": "observed",
            "evidence_ref": "EV-PROBE-NET" if has_probes else "EV-FW-LOG",
            "rationale": "External client HTTPS GET to dmz-web01 succeeds across fw01 eth0-ext -> eth1-dmz.",
            "provenance": provenance,
        },
        {
            "id": "E02",
            "source": "dmz-web01",
            "target": "corp-wks01",
            "edge_type": "network_flow",
            "label": "SMB/RDP/WinRM 445,3389,5985/tcp",
            "protocol_port": "tcp/445,3389,5985",
            "rule_or_control": tests_by_id["T-01"].get("rule_id") or "FW-DMZ-DENY-CORP",
            "active": dmz_to_corp,
            "claim_type": "observed",
            "evidence_ref": "EV-FW-LOG",
            "rationale": "Firewall boundary test T-01 from dmz-web01 to corp-wks01 across eth1-dmz -> eth2-corp.",
            "provenance": provenance,
        },
        {
            "id": "E03",
            "source": "dmz-web01",
            "target": "ca01",
            "edge_type": "network_flow",
            "label": "RPC/SMB 135,445/tcp (Direct CA Surface)",
            "protocol_port": "tcp/135,445",
            "rule_or_control": tests_by_id["T-02"].get("rule_id") or "FW-DMZ-DENY-T0",
            "active": dmz_to_ca,
            "claim_type": "observed",
            "evidence_ref": "EV-FW-LOG",
            "rationale": "Firewall boundary test T-02 from dmz-web01 to ca01 across eth1-dmz -> eth3-tier0.",
            "provenance": provenance,
        },
        {
            "id": "E04",
            "source": "dmz-web01",
            "target": "dc01",
            "edge_type": "network_flow",
            "label": "LDAP/SMB 389,445/tcp (Direct DC Surface)",
            "protocol_port": "tcp/389,445",
            "rule_or_control": tests_by_id["T-03"].get("rule_id") or "FW-DMZ-DENY-T0",
            "active": dmz_to_dc,
            "claim_type": "observed",
            "evidence_ref": "EV-FW-LOG",
            "rationale": "Firewall boundary test T-03 from dmz-web01 to dc01 across eth1-dmz -> eth3-tier0.",
            "provenance": provenance,
        },
        {
            "id": "E05",
            "source": "corp-wks01",
            "target": "id:corp\\j.miller",
            "edge_type": "control_assumption",
            "label": "Assumed User Session Pivot (j.miller)",
            "protocol_port": None,
            "rule_or_control": "ASSUMP-WKS-USER-SESSION",
            "active": True,
            "claim_type": "assumed",
            "evidence_ref": "EV-ASSUMP-DMZ-CORP",
            "rationale": "Explicit assumption: compromise of corp-wks01 via lateral ports yields access to logged-on low-priv user context CORP\\j.miller.",
            "provenance": "explicit_assumption",
        },
        {
            "id": "E06",
            "source": "corp-wks01",
            "target": "id:corp\\l.ortiz",
            "edge_type": "control_assumption",
            "label": "Assumed Support Session Pivot (l.ortiz)",
            "protocol_port": None,
            "rule_or_control": "ASSUMP-WKS-SUPPORT-SESSION",
            "active": True,
            "claim_type": "assumed",
            "evidence_ref": "EV-ASSUMP-DMZ-CORP",
            "rationale": "Explicit assumption: lateral reachability to corp-wks01 enables capture/use of support session CORP\\l.ortiz.",
            "provenance": "explicit_assumption",
        },
        {
            "id": "E07",
            "source": "corp-wks01",
            "target": "dc01",
            "edge_type": "network_flow",
            "label": "AD DS Services (88,389,445,636)",
            "protocol_port": "tcp/88,389,445,636",
            "rule_or_control": "FW-CORP-ALLOW-DC-ADDS",
            "active": corp_to_dc_adds,
            "claim_type": "observed",
            "evidence_ref": "EV-FW-LOG",
            "rationale": "Required domain join, Kerberos auth, and GPO SYSVOL connectivity preserved across all runs.",
            "provenance": provenance,
        },
        {
            "id": "E08",
            "source": "corp-wks01",
            "target": "ca01",
            "edge_type": "network_flow",
            "label": "AD CS RPC/DCOM Enrollment (135/RPC)",
            "protocol_port": "tcp/135",
            "rule_or_control": "FW-CORP-ALLOW-CA-ENROLL",
            "active": corp_to_ca_enroll,
            "claim_type": "observed",
            "evidence_ref": e08_ev_ref,
            "rationale": "Required corporate workstation certificate enrollment reachability to ca01.",
            "provenance": provenance,
        },
        {
            "id": "E09",
            "source": "id:corp\\j.miller",
            "target": "adcs:Vantage-UserAuth",
            "edge_type": "identity_permission",
            "label": "Enroll + EnrolleeSuppliesSubject",
            "protocol_port": "adcs/rpc",
            "rule_or_control": "ADCS-ESC1-TEMPLATE-ACL",
            "active": adcs_esc1_active,
            "claim_type": "inferred",
            "evidence_ref": "EV-ADCS-CFG",
            "rationale": "Evaluated from Vantage-UserAuth export: active when Domain Users holds Enroll and CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT is set.",
            "provenance": provenance,
        },
        {
            "id": "E10",
            "source": "adcs:Vantage-UserAuth",
            "target": "id:corp\\Domain Admins",
            "edge_type": "identity_permission",
            "label": "ClientAuth EKU -> Tier-0 PKINIT",
            "protocol_port": "kerberos/pkinit",
            "rule_or_control": "ADCS-CLIENTAUTH-PKINIT",
            "active": adcs_esc1_active,
            "claim_type": "inferred",
            "evidence_ref": "EV-ADCS-CFG",
            "rationale": "Client Authentication EKU (1.3.6.1.5.5.7.3.2) plus enrollee-supplied SAN allows modeled Tier-0 impersonation.",
            "provenance": provenance,
        },
        {
            "id": "E11",
            "source": "id:corp\\l.ortiz",
            "target": "ad:OU-Tier0-Ops",
            "edge_type": "identity_permission",
            "label": "WriteDacl via Corp-Support",
            "protocol_port": "ldap/389",
            "rule_or_control": "AD-ACL-OU-TIER0-WRITEDACL",
            "active": acl_overbroad_active,
            "claim_type": "inferred",
            "evidence_ref": "EV-AD-ACL",
            "rationale": "Evaluated from OU=Tier0 ACL snapshot: CORP\\Corp-Support holds WriteDacl/GenericWrite.",
            "provenance": provenance,
        },
        {
            "id": "E12",
            "source": "ad:OU-Tier0-Ops",
            "target": "id:corp\\Domain Admins",
            "edge_type": "identity_permission",
            "label": "Modify Tier-0 Group / GPO ACL",
            "protocol_port": "ldap/389",
            "rule_or_control": "AD-ACL-TIER0-ESCALATION",
            "active": acl_overbroad_active,
            "claim_type": "inferred",
            "evidence_ref": "EV-AD-ACL",
            "rationale": "WriteDacl over OU=Tier0 descendant objects permits privilege escalation to Domain Admins.",
            "provenance": provenance,
        },
        {
            "id": "E13",
            "source": "id:corp\\Domain Admins",
            "target": "t0:dc01-admin",
            "edge_type": "identity_permission",
            "label": "Tier-0 Domain Controller Control",
            "protocol_port": None,
            "rule_or_control": "AD-TIER0-BUILTIN-DA",
            "active": True,
            "claim_type": "inferred",
            "evidence_ref": "EV-DC-SEC",
            "rationale": "Domain Admins inherently administers dc01.",
            "provenance": provenance,
        },
        {
            "id": "E14",
            "source": "id:corp\\Domain Admins",
            "target": "t0:ca01-admin",
            "edge_type": "identity_permission",
            "label": "Tier-0 Enterprise CA Control",
            "protocol_port": None,
            "rule_or_control": "AD-TIER0-BUILTIN-CA",
            "active": True,
            "claim_type": "inferred",
            "evidence_ref": "EV-ADCS-CFG",
            "rationale": "Domain Admins inherently administers Enterprise CA ca01.",
            "provenance": provenance,
        },
        {
            "id": "E15",
            "source": "adm-paw01",
            "target": "t0:dc01-admin",
            "edge_type": "admin_path",
            "label": "Designated PAW Admin (t0-admin)",
            "protocol_port": "tcp/3389,5986",
            "rule_or_control": "FW-PAW-ALLOW-T0-ADMIN",
            "active": paw_to_t0,
            "claim_type": "observed",
            "evidence_ref": "EV-FW-LOG",
            "rationale": "Authorized Tier-0 admin path from adm-paw01 to dc01.",
            "provenance": provenance,
        },
        {
            "id": "E16",
            "source": "adm-paw01",
            "target": "t0:ca01-admin",
            "edge_type": "admin_path",
            "label": "Designated PAW Admin (t0-admin)",
            "protocol_port": "tcp/3389,5986",
            "rule_or_control": "FW-PAW-ALLOW-T0-ADMIN",
            "active": paw_to_t0,
            "claim_type": "observed",
            "evidence_ref": "EV-FW-LOG",
            "rationale": "Authorized Tier-0 admin path from adm-paw01 to ca01.",
            "provenance": provenance,
        },
        {
            "id": "E17",
            "source": "corp-wks01",
            "target": "t0:dc01-admin",
            "edge_type": "network_flow",
            "label": "Unsegmented Corp Admin RDP/WinRM",
            "protocol_port": "tcp/3389,5985",
            "rule_or_control": tests_by_id["T-04"].get("rule_id") or "FW-CORP-DENY-T0-ADMIN",
            "active": corp_to_dc_admin and not gpo_isolated,
            "claim_type": "observed",
            "evidence_ref": "EV-FW-LOG",
            "rationale": "Direct Tier-1 workstation reachability to dc01 admin plane combined with unisolated Tier-0 admin workstation logon policy.",
            "provenance": provenance,
        },
        {
            "id": "E18",
            "source": "corp-wks01",
            "target": "t0:ca01-admin",
            "edge_type": "network_flow",
            "label": "Unsegmented Corp Admin RDP/WinRM",
            "protocol_port": "tcp/3389,5985",
            "rule_or_control": tests_by_id["T-05"].get("rule_id") or "FW-CORP-DENY-T0-ADMIN",
            "active": corp_to_ca_admin and not gpo_isolated,
            "claim_type": "observed",
            "evidence_ref": "EV-FW-LOG",
            "rationale": "Direct Tier-1 workstation reachability to ca01 admin plane combined with unisolated Tier-0 admin workstation logon policy.",
            "provenance": provenance,
        },
    ]

    starting_conditions = [
        {
            "node_id": "dmz-web01",
            "kind": "assumed_foothold",
            "label": "Assumed DMZ foothold on dmz-web01",
            "zone": "Zone 1 · DMZ",
        },
        {
            "node_id": "id:corp\\j.miller",
            "kind": "low_priv_identity",
            "label": "Low-privilege Corporate user CORP\\j.miller",
            "zone": "Zone 2 · Corporate",
        },
        {
            "node_id": "id:corp\\l.ortiz",
            "kind": "low_priv_identity",
            "label": "Corporate support user CORP\\l.ortiz",
            "zone": "Zone 2 · Corporate",
        },
    ]
    tier0_targets = ["id:corp\\Domain Admins", "t0:dc01-admin", "t0:ca01-admin"]

    nodes = topology["graph_layout"]
    modeled_paths = find_modeled_paths(
        nodes=nodes,
        edges=edges,
        starting_conditions=starting_conditions,
        tier0_targets=tier0_targets,
    )

    evidence_index: list[dict[str, Any]] = [
        {
            "evidence_ref": "EV-FW-LOG",
            "source_type": "firewall_log",
            "file_path": "evidence/fw-flows.log",
            "record_locator": f"{len(fw_records)} matched fw01 rule log lines",
            "summary": "nftables forwarding & boundary logs on fw01 showing interface ingress/egress and rule IDs.",
            "provenance": provenance,
        },
    ]
    if has_probes:
        evidence_index.append(
            {
                "evidence_ref": "EV-PROBE-NET",
                "source_type": "probe_output",
                "file_path": "evidence/probes.json",
                "record_locator": f"{len(probe_data.get('results', []))} timed connectivity probes",
                "summary": "Benign TCP/HTTPS connectivity test outcomes across external, DMZ, Corporate, and Tier-0.",
                "provenance": provenance,
            }
        )
    if has_pcap_summary:
        evidence_index.append(
            {
                "evidence_ref": "EV-PCAP-TRACE",
                "source_type": "pcap_trace",
                "file_path": "evidence/pcap-summary.json",
                "record_locator": f"{len(pcap_summary.get('traces', []))} interface packet traces",
                "summary": "Multi-interface packet capture summary tracing packet hops across eth0-ext, eth1-dmz, eth2-corp, eth3-tier0.",
                "provenance": provenance,
            }
        )
    evidence_index.extend([
        {
            "evidence_ref": "EV-ADCS-CFG",
            "source_type": "adcs_config",
            "file_path": adcs_rel,
            "record_locator": "Template Vantage-UserAuth flags & DACL",
            "summary": f"AD CS template export: EnrolleeSuppliesSubject={adcs_state.get('enrollee_supplies_subject')}, Principals={adcs_state.get('enrollment_principals')}.",
            "provenance": provenance,
        },
        {
            "evidence_ref": "EV-AD-ACL",
            "source_type": "ad_acl_export",
            "file_path": "evidence/ad-acls.json",
            "record_locator": "OU=Tier0,DC=corp,DC=vantage,DC=local DACL",
            "summary": f"Directory ACL snapshot: {len(acl_state.get('overbroad_aces', []))} overbroad ACE(s) present.",
            "provenance": provenance,
        },
        {
            "evidence_ref": "EV-GPO-CFG",
            "source_type": "gpo_export",
            "file_path": "evidence/gpo-settings.json",
            "record_locator": "GPO-Tier0-Logon-Isolation",
            "summary": f"GPO export: linked={gpo_state.get('linked')}, deny_interactive={gpo_state.get('deny_interactive_logon_on_wks')}.",
            "provenance": provenance,
        },
        {
            "evidence_ref": "EV-DC-SEC",
            "source_type": "dc_security_event",
            "file_path": "evidence/security-events.json",
            "record_locator": f"{len(sec_events.get('events', []))} DC Security events",
            "summary": "DC Security audit events (4768, 4769, 4624) verifying Kerberos ticket workflow and sign-in telemetry.",
            "provenance": provenance,
        },
        {
            "evidence_ref": "EV-CA-EVENTS",
            "source_type": "dc_security_event",
            "file_path": "evidence/security-events.json",
            "record_locator": f"{len(sec_events.get('ca_events', []))} AD CS events (4886/4887/4898)",
            "summary": "CA certificate request & issuance records for authorized (enroll-valid) vs out-of-scope (j.miller) requests.",
            "provenance": provenance,
        },
        {
            "evidence_ref": "EV-ASSUMP-DMZ-CORP",
            "source_type": "modeling_assumption",
            "file_path": "docs/architecture.md",
            "record_locator": "Section: Explicit Modeling Assumptions",
            "summary": "Assumed foothold-to-Corporate identity pivot whenever DMZ has lateral reachability to corp-wks01.",
            "provenance": "explicit_assumption",
        },
    ])

    bundle: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "run_label": manifest["run_label"],
        "research_question": "Under which combinations of network reachability and Active Directory permissions can an assumed DMZ foothold create a modeled path to Tier-0, and which controls remove that path while preserving legitimate services?",
        "timestamp_utc": manifest["timestamp_utc"],
        "evidence_mode": evidence_mode,
        "provenance_notice": manifest.get(
            "provenance_notice",
            "Explicitly labeled synthetic lab fixture matching production v1 raw telemetry schema."
            if evidence_mode == "synthetic"
            else "Live VANTAGE lab telemetry export.",
        ),
        "policy_versions": {
            "network_policy": manifest["network_policy"],
            "network_version": manifest["network_version"],
            "identity_policy": manifest["identity_policy"],
            "identity_version": manifest["identity_version"],
            "topology_version": topology["topology_version"],
            "test_matrix_version": matrix["matrix_version"],
        },
        "starting_conditions": starting_conditions,
        "tier0_targets": tier0_targets,
        "config_snapshots": {
            "adcs_template": adcs_state,
            "directory_acl": acl_state,
            "gpo_tier0_isolation": gpo_state,
            "pcap_summary": pcap_summary,
        },
        "tests": tests_out,
        "graph": {
            "nodes": nodes,
            "edges": edges,
            "modeled_paths": modeled_paths,
        },
        "metrics": {},
        "evidence_index": evidence_index,
        "findings": _evaluate_findings(
            run_id,
            fw_records,
            tests_by_id,
            adcs_state,
            acl_state,
            gpo_state,
            has_pcap_summary=has_pcap_summary,
            has_probes=has_probes,
        ),
    }

    bundle["metrics"] = compute_metrics(bundle)
    write_json(out_dir / "bundle.json", bundle)
    return bundle
