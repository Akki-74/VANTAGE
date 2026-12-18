#!/usr/bin/env python3
"""Build VANTAGE pcap-summary.json from fw01 firewall logs and tcpdump interface text dumps."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

FW_RE = re.compile(
    r"\[VANTAGE-(?P<action>ALLOW|DENY)\s+(?P<rule>[A-Z0-9_-]+)\]\s+"
    r"(?:TEST=(?P<test_id>T-\d+)\s+)?IN=(?P<in_if>\S+)\s+OUT=(?P<out_if>\S+)\s+"
    r"SRC=(?P<src>\S+)\s+DST=(?P<dst>\S+)\s+PROTO=(?P<proto>\S+)\s+DPT=(?P<dpt>\d+)"
)
TCPDUMP_IP_RE = re.compile(
    r"IP\s+(?P<src>\d+\.\d+\.\d+\.\d+)\.(?P<sport>\d+)\s+>\s+(?P<dst>\d+\.\d+\.\d+\.\d+)\.(?P<dport>\d+):"
)

KNOWN_FLOW_LABELS: dict[tuple[str, str, int], tuple[str, str]] = {
    ("198.51.100.20", "10.10.10.10", 443): ("TRACE-EXT-WEB", "ext-client -> dmz-web01 (HTTPS 443)"),
    ("10.10.10.10", "10.20.20.20", 445): ("TRACE-DMZ-CORP", "dmz-web01 -> corp-wks01 (SMB 445)"),
    ("10.10.10.10", "10.30.30.20", 135): ("TRACE-DMZ-CA", "dmz-web01 -> ca01 (RPC 135)"),
    ("10.10.10.10", "10.30.30.10", 389): ("TRACE-DMZ-DC", "dmz-web01 -> dc01 (LDAP 389)"),
    ("10.20.20.20", "10.30.30.20", 135): ("TRACE-CORP-CA", "corp-wks01 -> ca01 (RPC 135 Authorized Enroll)"),
    ("10.20.20.20", "10.30.30.10", 88): ("TRACE-CORP-DC", "corp-wks01 -> dc01 (Kerberos 88)"),
}


def build_pcap_summary(fw_log_path: Path, pcap_txt_dir: Path | None = None) -> dict[str, Any]:
    """Summarize observed interface hops and firewall verdicts into pcap-summary.json."""
    observed_ifaces_by_tuple: dict[tuple[str, str, int], list[str]] = {}
    if pcap_txt_dir and pcap_txt_dir.exists():
        for txt_file in sorted(pcap_txt_dir.glob("*.txt")):
            iface = txt_file.stem
            for line in txt_file.read_text(encoding="utf-8", errors="replace").splitlines():
                m = TCPDUMP_IP_RE.search(line)
                if not m:
                    continue
                key = (m.group("src"), m.group("dst"), int(m.group("dport")))
                ifaces = observed_ifaces_by_tuple.setdefault(key, [])
                if iface not in ifaces:
                    ifaces.append(iface)

    traces_by_key: dict[tuple[str, str, int], dict[str, Any]] = {}
    if fw_log_path.exists():
        for idx, line in enumerate(fw_log_path.read_text(encoding="utf-8").splitlines(), start=1):
            m = FW_RE.search(line)
            if not m:
                continue
            src = m.group("src")
            dst = m.group("dst")
            dpt = int(m.group("dpt"))
            in_if = m.group("in_if")
            out_if = m.group("out_if")
            action = m.group("action").upper()
            rule = m.group("rule")
            key = (src, dst, dpt)

            ifaces = list(observed_ifaces_by_tuple.get(key, []))
            if not ifaces:
                ifaces = [in_if]
                if action == "ALLOW" and out_if and out_if != "NONE":
                    ifaces.append(out_if)

            default_id = f"TRACE-{idx:03d}"
            trace_id, flow_label = KNOWN_FLOW_LABELS.get(key, (default_id, f"{src} -> {dst}:{dpt}"))
            verdict = "FORWARDED" if action == "ALLOW" else "DROPPED_AT_INGRESS_BOUNDARY"
            traces_by_key[key] = {
                "trace_id": trace_id,
                "flow": flow_label,
                "src_ip": src,
                "dst_ip": dst,
                "port": dpt,
                "observed_interfaces": ifaces,
                "matched_rule": rule,
                "verdict": verdict,
            }

    return {
        "capture_host": "fw01.vantage.local",
        "traces": list(traces_by_key.values()),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate pcap-summary.json from fw01 captures and logs")
    parser.add_argument("--fw-log", required=True)
    parser.add_argument("--pcap-txt-dir")
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    summary = build_pcap_summary(
        fw_log_path=Path(args.fw_log),
        pcap_txt_dir=Path(args.pcap_txt_dir) if args.pcap_txt_dir else None,
    )
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"[fw01] Wrote {len(summary['traces'])} trace summary record(s) to {out_path}")


if __name__ == "__main__":
    main()
