"""Portfolio deliverable generator (SVG, Mermaid, offline HTML explorer, Markdown dossiers/reports)."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from .diff import compare_runs, diff_runs
from .models import load_json, resolve_bundle_path, write_json


def _esc(text: object) -> str:
    return html.escape(str(text), quote=True)


def _edge_style(edge: dict[str, Any]) -> tuple[str, str, str]:
    """Return (stroke_color, dasharray, badge_text) for a graph edge."""
    if not edge.get("active", False):
        return ("#94a3b8", "5,5", "DENIED")
    etype = edge["edge_type"]
    claim = edge["claim_type"]
    rule = str(edge.get("rule_or_control") or "")
    if etype == "network_flow":
        if "ALLOW" in rule and edge["id"] in {"E01", "E07", "E08"}:
            return ("#2563eb", "", f"ALLOW · {claim}")
        return ("#dc2626", "", f"EXPOSED · {claim}")
    if etype == "identity_permission":
        return ("#9333ea", "7,4", f"IDENTITY · {claim}")
    if etype == "control_assumption":
        return ("#d97706", "2,4", f"ASSUMED · {claim}")
    return ("#059669", "", f"PAW · {claim}")


def _node_colors(node: dict[str, Any], active_target_hits: set[str], start_ids: set[str]) -> tuple[str, str]:
    """Return (fill, stroke) for a node box."""
    nid = node["id"]
    kind = node["kind"]
    if nid in start_ids:
        return ("#fff7ed", "#ea580c")
    if kind == "tier0_target":
        if nid in active_target_hits:
            return ("#fef2f2", "#dc2626")
        return ("#ecfdf5", "#059669")
    if kind in {"adcs_template", "ad_object"}:
        return ("#faf5ff", "#7e22ce")
    if node["zone"] == "Shared Infra":
        return ("#f0fdfa", "#0d9488")
    return ("#f8fafc", "#334155")


def _render_graph_panel_svg(
    bundle: dict[str, Any],
    panel_title: str,
    y_offset: int,
    marker_suffix: str,
) -> str:
    """Render one fixed-layout run graph panel inside an SVG container."""
    nodes = bundle["graph"]["nodes"]
    edges = bundle["graph"]["edges"]
    node_map = {n["id"]: n for n in nodes}
    start_ids = {s["node_id"] for s in bundle["starting_conditions"]}
    active_target_hits = {
        p["target_node"] for p in bundle["graph"]["modeled_paths"] if p.get("active")
    }
    m = bundle["metrics"]

    parts: list[str] = [f'<g transform="translate(0,{y_offset})">']
    parts.append(
        '<rect x="12" y="8" width="1096" height="560" rx="12" fill="#ffffff" stroke="#cbd5e1" stroke-width="1.5"/>'
    )
    parts.append(
        f'<text x="28" y="34" font-family="Segoe UI, Arial, sans-serif" font-size="16" font-weight="700" fill="#0f172a">{_esc(panel_title)}</text>'
    )
    kpi_line = (
        f"Mode: {bundle['evidence_mode']} | "
        f"Unexpected Cross-Zone: {m['unexpected_cross_zone_reachability']['unexpected_allowed']}/{m['unexpected_cross_zone_reachability']['total_deny_tests']} | "
        f"Exposed Tier-0 Pairs: {m['modeled_tier0_exposure']['exposed_pairs']}/{m['modeled_tier0_exposure']['total_pairs']} | "
        f"Service Preservation: {m['service_preservation']['pass_rate_pct']}% | "
        f"Evidence Coverage: {m['evidence_coverage']['coverage_pct']}%"
    )
    parts.append(
        f'<text x="28" y="54" font-family="Segoe UI, Arial, sans-serif" font-size="12" fill="#475569">{_esc(kpi_line)}</text>'
    )

    # Zone background columns
    zone_bands = [
        (24, 155, "External", "#f8fafc"),
        (190, 195, "Zone 1 · DMZ (Tier-2)", "#fffbeb"),
        (398, 215, "Zone 2 · Corporate (Tier-1)", "#eff6ff"),
        (626, 470, "Zone 3 · Tier-0 & Shared Admin", "#fdf2f8"),
    ]
    for zx, zw, ztitle, zfill in zone_bands:
        parts.append(
            f'<rect x="{zx}" y="68" width="{zw}" height="486" rx="8" fill="{zfill}" stroke="#e2e8f0" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="{zx + 10}" y="86" font-family="Segoe UI, Arial, sans-serif" font-size="11" font-weight="700" fill="#334155">{_esc(ztitle)}</text>'
        )

    # Edges with slight deterministic curvature when nodes align horizontally
    for idx, edge in enumerate(edges):
        src = node_map.get(edge["source"])
        dst = node_map.get(edge["target"])
        if not src or not dst:
            continue
        x1, y1 = float(src["x"]), float(src["y"])
        x2, y2 = float(dst["x"]), float(dst["y"])
        color, dash, tag = _edge_style(edge)
        stroke_w = "2.2" if edge.get("active") else "1.3"
        opacity = "0.92" if edge.get("active") else "0.5"
        curve_offset = ((idx % 3) - 1) * 18
        mx = (x1 + x2) / 2.0
        my = (y1 + y2) / 2.0 + curve_offset
        dash_attr = f' stroke-dasharray="{dash}"' if dash else ""
        marker = f"url(#arrow-{marker_suffix})" if edge.get("active") else f"url(#arrow-muted-{marker_suffix})"
        parts.append(
            f'<path d="M {x1} {y1} Q {mx} {my} {x2} {y2}" fill="none" stroke="{color}" '
            f'stroke-width="{stroke_w}" opacity="{opacity}"{dash_attr} marker-end="{marker}"/>'
        )
        lx = (x1 + 2 * mx + x2) / 4.0
        ly = (y1 + 2 * my + y2) / 4.0 - 4
        short_lbl = f"{edge['id']} ({tag.split(' · ')[0]})"
        parts.append(
            f'<rect x="{lx - 34}" y="{ly - 9}" width="68" height="13" rx="3" fill="#ffffff" opacity="0.88" stroke="{color}" stroke-width="0.6"/>'
        )
        parts.append(
            f'<text x="{lx}" y="{ly + 1}" text-anchor="middle" font-family="Consolas, monospace" font-size="8.5" font-weight="600" fill="{color}">{_esc(short_lbl)}</text>'
        )

    # Nodes
    for node in nodes:
        nx, ny = float(node["x"]), float(node["y"])
        fill, stroke = _node_colors(node, active_target_hits, start_ids)
        w, h = 148, 48
        parts.append(
            f'<rect x="{nx - w / 2}" y="{ny - h / 2}" width="{w}" height="{h}" rx="8" fill="{fill}" stroke="{stroke}" stroke-width="2"/>'
        )
        lines = str(node["label"]).split("\n")
        for li, line in enumerate(lines[:2]):
            ly = ny - 4 + li * 14 if len(lines) > 1 else ny + 4
            weight = "700" if li == 0 else "500"
            fsize = "11" if li == 0 else "9.5"
            parts.append(
                f'<text x="{nx}" y="{ly}" text-anchor="middle" font-family="Segoe UI, Arial, sans-serif" font-size="{fsize}" font-weight="{weight}" fill="#0f172a">{_esc(line)}</text>'
            )
    parts.append("</g>")
    return "\n".join(parts)


def render_baseline_vs_hardened_svg(run_a: dict[str, Any], run_d: dict[str, Any], out_path: Path) -> None:
    """Render fixed-layout Baseline vs Hardened attack-path comparison SVG."""
    svg = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<svg xmlns="http://www.w3.org/2000/svg" width="1120" height="1220" viewBox="0 0 1120 1220">',
        '<rect width="1120" height="1220" fill="#f1f5f9"/>',
        '<defs>',
        '  <marker id="arrow-top" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L0,6 L8,3 z" fill="#334155"/></marker>',
        '  <marker id="arrow-muted-top" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L0,6 L8,3 z" fill="#94a3b8"/></marker>',
        '  <marker id="arrow-bot" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L0,6 L8,3 z" fill="#334155"/></marker>',
        '  <marker id="arrow-muted-bot" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L0,6 L8,3 z" fill="#94a3b8"/></marker>',
        '</defs>',
        '<text x="24" y="30" font-family="Segoe UI, Arial, sans-serif" font-size="20" font-weight="800" fill="#0f172a">VANTAGE — Before vs. After Attack-Path Comparison (Fixed Topology Layout)</text>',
        '<text x="24" y="50" font-family="Segoe UI, Arial, sans-serif" font-size="12" fill="#475569">Legend: Solid Red = Exposed Network Flow | Solid Blue = Approved Flow | Dashed Purple = Inferred AD/AD CS Permission | Dotted Amber = Explicit Assumption | Solid Teal = PAW Admin | Gray Dashed = Denied/Removed</text>',
        _render_graph_panel_svg(run_a, f"BEFORE · {run_a['run_id']} ({run_a['run_label']})", 64, "top"),
        _render_graph_panel_svg(run_d, f"AFTER · {run_d['run_id']} ({run_d['run_label']})", 642, "bot"),
        '</svg>',
    ]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(svg), encoding="utf-8")


def render_zones_and_tiers_svg(out_path: Path) -> None:
    """Render two-layer diagram separating Network Zones from Administrative Tiers."""
    svg = """<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="1060" height="620" viewBox="0 0 1060 620">
  <rect width="1060" height="620" fill="#f8fafc"/>
  <text x="28" y="34" font-family="Segoe UI, Arial, sans-serif" font-size="20" font-weight="800" fill="#0f172a">VANTAGE — Network Zones vs. Administrative Privilege Tiers</text>
  <text x="28" y="54" font-family="Segoe UI, Arial, sans-serif" font-size="12" fill="#475569">Layer 1 enforces IP/Port reachability via fw01; Layer 2 enforces Identity, AD CS, and GPO logon boundaries (Microsoft Enterprise Access Model).</text>

  <!-- Layer 1 -->
  <rect x="24" y="74" width="1012" height="245" rx="12" fill="#ffffff" stroke="#cbd5e1" stroke-width="1.5"/>
  <text x="42" y="98" font-family="Segoe UI, Arial, sans-serif" font-size="14" font-weight="700" fill="#1e293b">Layer 1 · Network Segmentation &amp; Firewall Routing (fw01)</text>
  <rect x="44" y="118" width="170" height="175" rx="8" fill="#f1f5f9" stroke="#64748b"/>
  <text x="129" y="142" text-anchor="middle" font-family="Segoe UI" font-size="12" font-weight="700">External (eth0-ext)</text>
  <text x="129" y="162" text-anchor="middle" font-family="Consolas" font-size="11">198.51.100.0/24</text>
  <text x="129" y="190" text-anchor="middle" font-family="Segoe UI" font-size="11">ext-client (.20)</text>

  <rect x="244" y="118" width="175" height="175" rx="8" fill="#fffbeb" stroke="#d97706"/>
  <text x="331" y="142" text-anchor="middle" font-family="Segoe UI" font-size="12" font-weight="700">Zone 1 · DMZ (eth1-dmz)</text>
  <text x="331" y="162" text-anchor="middle" font-family="Consolas" font-size="11">10.10.10.0/24</text>
  <text x="331" y="190" text-anchor="middle" font-family="Segoe UI" font-size="11">dmz-web01 (.10)</text>
  <text x="331" y="212" text-anchor="middle" font-family="Segoe UI" font-size="10" fill="#92400e">Single-homed; egress denied</text>

  <rect x="450" y="118" width="195" height="175" rx="8" fill="#eff6ff" stroke="#2563eb"/>
  <text x="547" y="142" text-anchor="middle" font-family="Segoe UI" font-size="12" font-weight="700">Zone 2 · Corporate (eth2)</text>
  <text x="547" y="162" text-anchor="middle" font-family="Consolas" font-size="11">10.20.20.0/24</text>
  <text x="547" y="190" text-anchor="middle" font-family="Segoe UI" font-size="11">corp-wks01 (.20)</text>
  <text x="547" y="212" text-anchor="middle" font-family="Segoe UI" font-size="10" fill="#1e40af">AD DS + CA RPC only</text>

  <rect x="676" y="118" width="185" height="175" rx="8" fill="#fdf2f8" stroke="#be185d"/>
  <text x="768" y="142" text-anchor="middle" font-family="Segoe UI" font-size="12" font-weight="700">Zone 3 · Tier-0 (eth3)</text>
  <text x="768" y="162" text-anchor="middle" font-family="Consolas" font-size="11">10.30.30.0/24</text>
  <text x="768" y="190" text-anchor="middle" font-family="Segoe UI" font-size="11">dc01 (.10) | ca01 (.20)</text>
  <text x="768" y="212" text-anchor="middle" font-family="Segoe UI" font-size="10" fill="#9d174d">Admin ports: PAW only</text>

  <rect x="886" y="118" width="132" height="175" rx="8" fill="#f0fdfa" stroke="#0d9488"/>
  <text x="952" y="142" text-anchor="middle" font-family="Segoe UI" font-size="12" font-weight="700">Mgmt (eth4)</text>
  <text x="952" y="162" text-anchor="middle" font-family="Consolas" font-size="11">10.99.0.0/24</text>
  <text x="952" y="190" text-anchor="middle" font-family="Segoe UI" font-size="11">adm-paw01 (.10)</text>
  <text x="952" y="212" text-anchor="middle" font-family="Segoe UI" font-size="11">log01 (.20)</text>

  <!-- Layer 2 -->
  <rect x="24" y="340" width="1012" height="252" rx="12" fill="#ffffff" stroke="#cbd5e1" stroke-width="1.5"/>
  <text x="42" y="366" font-family="Segoe UI, Arial, sans-serif" font-size="14" font-weight="700" fill="#1e293b">Layer 2 · Administrative Privilege Boundaries (Enterprise Access Model)</text>

  <rect x="44" y="388" width="300" height="180" rx="8" fill="#fdf2f8" stroke="#dc2626" stroke-width="1.5"/>
  <text x="194" y="412" text-anchor="middle" font-family="Segoe UI" font-size="13" font-weight="700" fill="#991b1b">Tier-0 · Control Plane</text>
  <text x="64" y="438" font-family="Segoe UI" font-size="11">• Assets: dc01, ca01, adm-paw01, OU=Tier0</text>
  <text x="64" y="460" font-family="Segoe UI" font-size="11">• Identities: CORP\\t0-admin, Domain Admins</text>
  <text x="64" y="482" font-family="Segoe UI" font-size="11">• Controls: AD CS template ACL, no Enrollee SAN</text>
  <text x="64" y="504" font-family="Segoe UI" font-size="11">• Isolation: GPO denies T0 logon on workstations</text>

  <rect x="374" y="388" width="315" height="180" rx="8" fill="#eff6ff" stroke="#2563eb" stroke-width="1.5"/>
  <text x="531" y="412" text-anchor="middle" font-family="Segoe UI" font-size="13" font-weight="700" fill="#1e40af">Tier-1 · Corporate Operations</text>
  <text x="394" y="438" font-family="Segoe UI" font-size="11">• Assets: corp-wks01 (domain-joined)</text>
  <text x="394" y="460" font-family="Segoe UI" font-size="11">• Identities: j.miller, l.ortiz, enroll-valid</text>
  <text x="394" y="482" font-family="Segoe UI" font-size="11">• Allowed: Kerberos/LDAP/GPO + authorized enroll</text>
  <text x="394" y="504" font-family="Segoe UI" font-size="11">• Blocked: WriteDacl on OU=Tier0; T0 RDP/WinRM</text>

  <rect x="719" y="388" width="299" height="180" rx="8" fill="#fffbeb" stroke="#d97706" stroke-width="1.5"/>
  <text x="868" y="412" text-anchor="middle" font-family="Segoe UI" font-size="13" font-weight="700" fill="#92400e">Tier-2 · Perimeter Untrusted</text>
  <text x="739" y="438" font-family="Segoe UI" font-size="11">• Assets: dmz-web01 (non-domain Linux)</text>
  <text x="739" y="460" font-family="Segoe UI" font-size="11">• Exposure: Public HTTPS 443 ingress only</text>
  <text x="739" y="482" font-family="Segoe UI" font-size="11">• Assumption: Foothold-to-Corp link modeled</text>
  <text x="739" y="504" font-family="Segoe UI" font-size="11">  explicitly; severed by FW-DMZ-DENY-CORP</text>
</svg>
"""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(svg, encoding="utf-8")


def render_routing_trace_svg(out_path: Path) -> None:
    """Render packet path trace across fw01 interfaces for permitted and denied flows."""
    svg = """<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="1060" height="470" viewBox="0 0 1060 470">
  <rect width="1060" height="470" fill="#ffffff"/>
  <text x="24" y="32" font-family="Segoe UI, Arial, sans-serif" font-size="19" font-weight="800" fill="#0f172a">VANTAGE — Controlled Packet Path &amp; Firewall Rule Attribution</text>
  <text x="24" y="52" font-family="Segoe UI, Arial, sans-serif" font-size="12" fill="#475569">Shows source/destination IP at each interface observation point on fw01, matched rule ID, and hard boundary termination in Run D.</text>

  <!-- Flow 1 -->
  <rect x="24" y="74" width="1012" height="82" rx="8" fill="#f0fdf4" stroke="#16a34a"/>
  <text x="40" y="96" font-family="Segoe UI" font-size="12" font-weight="700" fill="#166534">FLOW 1 · External Web Ingress (T-07) — ALLOWED IN ALL RUNS</text>
  <text x="40" y="118" font-family="Consolas" font-size="11" fill="#0f172a">ext-client (198.51.100.20)  ──[eth0-ext 198.51.100.1]──▶  fw01 [FW-EXT-ALLOW-DMZ-WEB]  ──[eth1-dmz 10.10.10.1]──▶  dmz-web01 (10.10.10.10:443)</text>
  <text x="40" y="138" font-family="Segoe UI" font-size="10.5" fill="#15803d">Packet reaches DMZ HTTPS listener; HTTP 200 /healthz confirmed from external test segment.</text>

  <!-- Flow 2 -->
  <rect x="24" y="170" width="1012" height="82" rx="8" fill="#eff6ff" stroke="#2563eb"/>
  <text x="40" y="192" font-family="Segoe UI" font-size="12" font-weight="700" fill="#1e40af">FLOW 2 · Corporate Domain &amp; Authorized CA Enrollment (T-08, T-09, T-10) — ALLOWED IN ALL RUNS</text>
  <text x="40" y="214" font-family="Consolas" font-size="11" fill="#0f172a">corp-wks01 (10.20.20.20)  ──[eth2-corp 10.20.20.1]──▶  fw01 [FW-CORP-ALLOW-DC-ADDS / CA-ENROLL]  ──[eth3-tier0 10.30.30.1]──▶  dc01 (.10) / ca01 (.20)</text>
  <text x="40" y="234" font-family="Segoe UI" font-size="10.5" fill="#1d4ed8">Required ports 53,88,135,389,445,464,636 + dynamic RPC permitted; Kerberos 4768/4769 and CA 4887 logged.</text>

  <!-- Flow 3 -->
  <rect x="24" y="266" width="1012" height="82" rx="8" fill="#fef2f2" stroke="#dc2626"/>
  <text x="40" y="288" font-family="Segoe UI" font-size="12" font-weight="700" fill="#991b1b">FLOW 3 · DMZ Lateral / Tier-0 Pivot Attempt (T-01, T-02, T-03) — ALLOWED IN A/C, DENIED AT fw01 IN B/D</text>
  <text x="40" y="310" font-family="Consolas" font-size="11" fill="#0f172a">dmz-web01 (10.10.10.10)  ──[eth1-dmz 10.10.10.1]──▶  fw01 ✕ DROPPED [FW-DMZ-DENY-CORP / FW-DMZ-DENY-T0]  ✕──X  eth2-corp / eth3-tier0</text>
  <text x="40" y="330" font-family="Segoe UI" font-size="10.5" fill="#b91c1c">Run A/C: packet crossed eth2-corp/eth3-tier0. Run B/D: packet captured on eth1-dmz ingress ONLY; 0 packets forwarded onto Corporate or Tier-0.</text>

  <!-- Flow 4 -->
  <rect x="24" y="362" width="1012" height="82" rx="8" fill="#fff7ed" stroke="#ea580c"/>
  <text x="40" y="384" font-family="Segoe UI" font-size="12" font-weight="700" fill="#9a3412">FLOW 4 · Corporate-to-Tier-0 Admin Plane vs. PAW Path (T-04, T-05 vs. T-11) — HARDENED IN B/D</text>
  <text x="40" y="406" font-family="Consolas" font-size="11" fill="#0f172a">corp-wks01 (10.20.20.20:3389/5985) ──▶ fw01 ✕ [FW-CORP-DENY-T0-ADMIN]   |   adm-paw01 (10.99.0.10) ──▶ fw01 [FW-PAW-ALLOW-T0-ADMIN] ──▶ dc01/ca01</text>
  <text x="40" y="426" font-family="Segoe UI" font-size="10.5" fill="#c2410c">Enforces Microsoft Enterprise Access Model: Tier-1 workstations lose admin ports while designated PAW retains recoverable Tier-0 management.</text>
</svg>
"""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(svg, encoding="utf-8")


def render_mermaid_files(run_a: dict[str, Any], run_d: dict[str, Any], out_dir: Path) -> None:
    """Write Mermaid source diagrams for Attack-Path comparison and Zones-vs-Tiers."""
    def _mmd_for(bundle: dict[str, Any], title: str) -> str:
        lines = [f"%% {title}", "flowchart LR"]
        for edge in bundle["graph"]["edges"]:
            src = edge["source"].replace("\\", "_").replace(":", "_").replace("-", "_")
            dst = edge["target"].replace("\\", "_").replace(":", "_").replace("-", "_")
            lbl = f"{edge['id']}: {edge['claim_type']} ({'ACTIVE' if edge['active'] else 'DENIED'})"
            arrow = "-->" if edge["active"] else "-.->"
            lines.append(f'  {src}["{edge["source"]}"] {arrow}|"{lbl}"| {dst}["{edge["target"]}"]')
        return "\n".join(lines)

    attack_mmd = (
        _mmd_for(run_a, "Run A Baseline")
        + "\n\n"
        + _mmd_for(run_d, "Run D Combined Hardened")
        + "\n"
    )
    (out_dir / "attack-path-graphs.mmd").write_text(attack_mmd, encoding="utf-8")

    arch_mmd = """flowchart TB
  subgraph L1["Layer 1: Network Zones (fw01 Boundary)"]
    EXT["External 198.51.100.0/24 (ext-client)"]
    DMZ["Zone 1 DMZ 10.10.10.0/24 (dmz-web01)"]
    CORP["Zone 2 Corporate 10.20.20.0/24 (corp-wks01)"]
    T0["Zone 3 Tier-0 10.30.30.0/24 (dc01, ca01)"]
    MGMT["Shared Infra 10.99.0.0/24 (adm-paw01, log01)"]
    EXT -->|443/tcp| DMZ
    CORP -->|AD DS + CA RPC| T0
    MGMT -->|PAW Admin| T0
  end
  subgraph L2["Layer 2: Enterprise Access Model Tiers"]
    Tier2["Tier-2 DMZ Untrusted"]
    Tier1["Tier-1 Corporate Users & Workstations"]
    Tier0["Tier-0 Domain Controller, AD CS, PAW"]
  end
"""
    (out_dir / "architecture-zones-and-tiers.mmd").write_text(arch_mmd, encoding="utf-8")


def render_html_dashboard(
    bundles: list[dict[str, Any]],
    comparison: dict[str, Any],
    drift_diff: dict[str, Any] | None,
    out_path: Path,
) -> None:
    """Write a self-contained offline interactive portfolio explorer HTML page."""
    embedded_json = json.dumps(
        {
            "bundles": bundles,
            "comparison": comparison,
            "drift_diff": drift_diff,
        },
        ensure_ascii=False,
    ).replace("</", "<\\/")

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>VANTAGE — Segmented Enterprise &amp; Active Directory Attack-Path Lab</title>
<style>
  :root {{
    --bg: #0b1120;
    --panel: #111827;
    --panel2: #1e293b;
    --border: #334155;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --danger: #ef4444;
    --ok: #10b981;
    --warn: #f59e0b;
    --purple: #a855f7;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
    background: var(--bg); color: var(--text); line-height: 1.5;
  }}
  header {{
    padding: 20px 28px; border-bottom: 1px solid var(--border);
    background: linear-gradient(135deg, #0f172a, #111827);
  }}
  h1 {{ margin: 0 0 6px; font-size: 22px; }}
  .subtitle {{ color: var(--muted); font-size: 13px; margin: 0; }}
  .container {{ max-width: 1320px; margin: 0 auto; padding: 20px 24px 48px; }}
  .banner {{
    background: #172554; border: 1px solid #3b82f6; border-radius: 10px;
    padding: 12px 16px; margin-bottom: 18px; font-size: 13px;
  }}
  .tabs {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 16px; }}
  .tab-btn {{
    background: var(--panel2); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 9px 14px; cursor: pointer; font-weight: 600; font-size: 13px;
  }}
  .tab-btn.active {{ background: #0284c7; border-color: #38bdf8; color: #fff; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; margin-bottom: 18px; }}
  .kpi {{
    background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px;
  }}
  .kpi-label {{ color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }}
  .kpi-val {{ font-size: 26px; font-weight: 800; margin: 4px 0; }}
  .kpi-sub {{ color: var(--muted); font-size: 12px; }}
  .graph-layout {{ display: grid; grid-template-columns: 1fr 360px; gap: 16px; margin-bottom: 22px; }}
  @media (max-width: 1060px) {{ .graph-layout {{ grid-template-columns: 1fr; }} }}
  .card {{
    background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 16px;
  }}
  .card h2 {{ margin: 0 0 10px; font-size: 16px; }}
  svg#graph-svg {{ width: 100%; height: auto; background: #f8fafc; border-radius: 8px; border: 1px solid #cbd5e1; }}
  .edge-row {{ cursor: pointer; }}
  .inspector-box {{ font-size: 13px; }}
  .pill {{
    display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700;
  }}
  .pill-ok {{ background: #064e3b; color: #6ee7b7; }}
  .pill-bad {{ background: #7f1d1d; color: #fca5a5; }}
  .pill-warn {{ background: #78350f; color: #fcd34d; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; margin-top: 8px; }}
  th, td {{ border-bottom: 1px solid var(--border); padding: 8px 10px; text-align: left; vertical-align: top; }}
  th {{ color: var(--muted); font-size: 12px; text-transform: uppercase; }}
  pre {{
    background: #020617; border: 1px solid var(--border); border-radius: 8px;
    padding: 12px; overflow-x: auto; font-size: 12px; color: #cbd5e1;
  }}
  .grid-2 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(380px, 1fr)); gap: 16px; margin-top: 18px; }}
</style>
</head>
<body>
<header>
  <h1>VANTAGE — Segmented Enterprise &amp; Active Directory Attack-Path Lab</h1>
  <p class="subtitle">Offline-Reproducible Portfolio Explorer · Fixed-Layout Before/After Graph, Evidence Inspector &amp; 2×2 Factorial Scorecard</p>
</header>
<div class="container">
  <div id="provenance-banner" class="banner"></div>
  <div id="run-tabs" class="tabs"></div>
  <div id="kpi-grid" class="kpi-grid"></div>

  <div class="graph-layout">
    <div class="card">
      <h2 id="graph-title">Attack-Path Graph</h2>
      <p class="subtitle" style="margin-bottom:10px;">Click any edge label or line to inspect its claim classification (<code>observed</code>, <code>inferred</code>, <code>assumed</code>), matched rule, and evidence file.</p>
      <svg id="graph-svg" viewBox="0 0 1120 560"></svg>
    </div>
    <div class="card inspector-box">
      <h2>Edge &amp; Path Inspector</h2>
      <div id="inspector-content"><p style="color:#94a3b8;">Select an edge in the graph to inspect its rule, provenance, and linked evidence artifact.</p></div>
      <h2 style="margin-top:18px;">Active Modeled Tier-0 Paths</h2>
      <div id="paths-list"></div>
    </div>
  </div>

  <div class="card">
    <h2>Four-Run Factorial Experiment Scorecard</h2>
    <table id="scorecard-table"></table>
  </div>

  <div class="grid-2">
    <div class="card">
      <h2>Test Matrix Outcomes (Current Run)</h2>
      <div style="max-height:380px;overflow:auto;">
        <table id="tests-table"></table>
      </div>
    </div>
    <div class="card">
      <h2>Findings &amp; Regression Gate</h2>
      <div id="findings-panel"></div>
      <div id="drift-panel" style="margin-top:14px;"></div>
    </div>
  </div>
</div>

<script>
const DATA = {embedded_json};
let activeRunIdx = 0;

function esc(s) {{
  return String(s ?? "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
}}

function edgeColor(e) {{
  if (!e.active) return {{color:"#94a3b8", dash:"5,5", tag:"DENIED"}};
  if (e.edge_type === "network_flow") {{
    if ((e.rule_or_control || "").includes("ALLOW") && ["E01","E07","E08"].includes(e.id)) {{
      return {{color:"#2563eb", dash:"", tag:"ALLOW"}};
    }}
    return {{color:"#dc2626", dash:"", tag:"EXPOSED"}};
  }}
  if (e.edge_type === "identity_permission") return {{color:"#9333ea", dash:"7,4", tag:"IDENTITY"}};
  if (e.edge_type === "control_assumption") return {{color:"#d97706", dash:"2,4", tag:"ASSUMED"}};
  return {{color:"#059669", dash:"", tag:"PAW"}};
}}

function renderTabs() {{
  const el = document.getElementById("run-tabs");
  el.innerHTML = DATA.bundles.map((b, i) => `
    <button class="tab-btn ${{i===activeRunIdx?'active':''}}" onclick="selectRun(${{i}})">
      ${{esc(b.run_id)}} · ${{esc(b.run_label)}}
    </button>
  `).join("");
}}

function selectRun(idx) {{
  activeRunIdx = idx;
  renderTabs();
  renderCurrentRun();
}}

function inspectEdge(edgeId) {{
  const b = DATA.bundles[activeRunIdx];
  const e = b.graph.edges.find(x => x.id === edgeId);
  const ev = b.evidence_index.find(x => x.evidence_ref === e.evidence_ref);
  document.getElementById("inspector-content").innerHTML = `
    <p><strong>${{esc(e.id)}}</strong> — ${{esc(e.label)}}</p>
    <p><span class="pill ${{e.active?'pill-warn':'pill-ok'}}">${{e.active?'ACTIVE':'DENIED / REMOVED'}}</span>
       <span class="pill pill-ok">${{esc(e.claim_type.toUpperCase())}}</span></p>
    <p><strong>Source → Target:</strong> <code>${{esc(e.source)}}</code> → <code>${{esc(e.target)}}</code></p>
    <p><strong>Rule / Control:</strong> <code>${{esc(e.rule_or_control)}}</code></p>
    <p><strong>Provenance:</strong> <code>${{esc(e.provenance)}}</code></p>
    <p><strong>Evidence Ref:</strong> <code>${{esc(e.evidence_ref)}}</code> (${{esc(ev ? ev.file_path : '')}})</p>
    <p style="color:#cbd5e1;">${{esc(e.rationale)}}</p>
    ${{ev ? `<p style="color:#94a3b8;font-size:12px;"><em>${{esc(ev.summary)}}</em></p>` : ''}}
  `;
}}

function renderCurrentRun() {{
  const b = DATA.bundles[activeRunIdx];
  const m = b.metrics;
  document.getElementById("provenance-banner").innerHTML =
    `<strong>Current Bundle:</strong> <code>${{esc(b.run_id)}}</code> · Evidence Mode: <code>${{esc(b.evidence_mode)}}</code> · ${{esc(b.provenance_notice)}}`;

  document.getElementById("kpi-grid").innerHTML = `
    <div class="kpi"><div class="kpi-label">Unexpected Cross-Zone</div>
      <div class="kpi-val" style="color:${{m.unexpected_cross_zone_reachability.unexpected_allowed===0 && m.unexpected_cross_zone_reachability.inconclusive_count===0?'#10b981':(m.unexpected_cross_zone_reachability.unexpected_allowed===0?'#f59e0b':'#ef4444')}}">${{m.unexpected_cross_zone_reachability.unexpected_allowed}} / ${{m.unexpected_cross_zone_reachability.total_deny_tests}}</div>
      <div class="kpi-sub">Deny tests unexpectedly allowed (${{m.unexpected_cross_zone_reachability.inconclusive_count}} inconclusive)</div></div>
    <div class="kpi"><div class="kpi-label">Modeled Tier-0 Exposure</div>
      <div class="kpi-val" style="color:${{m.modeled_tier0_exposure.exposed_pairs===0?'#10b981':'#ef4444'}}">${{m.modeled_tier0_exposure.exposed_pairs}} / ${{m.modeled_tier0_exposure.total_pairs}}</div>
      <div class="kpi-sub">${{m.modeled_tier0_exposure.active_path_count}} modeled path(s)</div></div>
    <div class="kpi"><div class="kpi-label">Service Preservation</div>
      <div class="kpi-val" style="color:#38bdf8">${{m.service_preservation.pass_rate_pct}}%</div>
      <div class="kpi-sub">${{m.service_preservation.passed}} / ${{m.service_preservation.total}} approved workflows pass</div></div>
    <div class="kpi"><div class="kpi-label">Evidence Coverage</div>
      <div class="kpi-val" style="color:#10b981">${{m.evidence_coverage.coverage_pct}}%</div>
      <div class="kpi-sub">Obs:${{m.evidence_coverage.by_claim_type.observed}} · Inf:${{m.evidence_coverage.by_claim_type.inferred}} · Assump:${{m.evidence_coverage.by_claim_type.assumed}}</div></div>
  `;

  document.getElementById("graph-title").textContent = `${{b.run_id}} — ${{b.run_label}}`;
  const svg = document.getElementById("graph-svg");
  const nodeMap = Object.fromEntries(b.graph.nodes.map(n => [n.id, n]));
  const startIds = new Set(b.starting_conditions.map(s => s.node_id));
  const hitTargets = new Set(b.graph.modeled_paths.filter(p => p.active).map(p => p.target_node));
  const bands = [
    [16,155,"External","#f8fafc"], [182,195,"Zone 1 · DMZ","#fffbeb"],
    [390,215,"Zone 2 · Corporate","#eff6ff"], [618,482,"Zone 3 · Tier-0 & Admin","#fdf2f8"]
  ];
  let out = `<defs><marker id="arr" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L0,6 L8,3 z" fill="#334155"/></marker></defs>`;
  bands.forEach(([x,w,t,c]) => {{
    out += `<rect x="${{x}}" y="14" width="${{w}}" height="532" rx="8" fill="${{c}}" stroke="#cbd5e1"/>`;
    out += `<text x="${{x+10}}" y="34" font-size="12" font-weight="700" fill="#334155">${{esc(t)}}</text>`;
  }});
  b.graph.edges.forEach((e, idx) => {{
    const s = nodeMap[e.source], d = nodeMap[e.target];
    if (!s || !d) return;
    const st = edgeColor(e);
    const co = ((idx % 3) - 1) * 18;
    const mx = (s.x + d.x)/2, my = (s.y + d.y)/2 + co;
    const lx = (s.x + 2*mx + d.x)/4, ly = (s.y + 2*my + d.y)/4;
    out += `<g class="edge-row" onclick="inspectEdge('${{esc(e.id)}}')">
      <path d="M ${{s.x}} ${{s.y}} Q ${{mx}} ${{my}} ${{d.x}} ${{d.y}}" fill="none" stroke="${{st.color}}" stroke-width="${{e.active?2.4:1.3}}" opacity="${{e.active?0.9:0.45}}" ${{st.dash?`stroke-dasharray="${{st.dash}}"`:''}} marker-end="url(#arr)"/>
      <rect x="${{lx-32}}" y="${{ly-9}}" width="64" height="14" rx="3" fill="#fff" stroke="${{st.color}}" stroke-width="0.7"/>
      <text x="${{lx}}" y="${{ly+1}}" text-anchor="middle" font-family="Consolas,monospace" font-size="9" font-weight="700" fill="${{st.color}}">${{esc(e.id)}} (${{st.tag}})</text>
    </g>`;
  }});
  b.graph.nodes.forEach(n => {{
    let fill = "#f8fafc", stroke = "#334155";
    if (startIds.has(n.id)) {{ fill="#fff7ed"; stroke="#ea580c"; }}
    else if (n.kind === "tier0_target") {{ fill=hitTargets.has(n.id)?"#fef2f2":"#ecfdf5"; stroke=hitTargets.has(n.id)?"#dc2626":"#059669"; }}
    else if (n.kind === "adcs_template" || n.kind === "ad_object") {{ fill="#faf5ff"; stroke="#7e22ce"; }}
    out += `<rect x="${{n.x-74}}" y="${{n.y-24}}" width="148" height="48" rx="8" fill="${{fill}}" stroke="${{stroke}}" stroke-width="2"/>`;
    const lines = String(n.label).split("\\n");
    lines.slice(0,2).forEach((ln,i) => {{
      out += `<text x="${{n.x}}" y="${{lines.length>1?(n.y-4+i*14):(n.y+4)}}" text-anchor="middle" font-size="${{i===0?11:9.5}}" font-weight="${{i===0?700:500}}" fill="#0f172a">${{esc(ln)}}</text>`;
    }});
  }});
  svg.innerHTML = out;

  const pathsEl = document.getElementById("paths-list");
  if (!b.graph.modeled_paths.length) {{
    pathsEl.innerHTML = `<p><span class="pill pill-ok">0 MODELED TIER-0 PATHS</span></p>`;
  }} else {{
    pathsEl.innerHTML = b.graph.modeled_paths.slice(0,8).map(p => `
      <div style="margin-bottom:8px;padding:6px 8px;background:#1e293b;border-radius:6px;font-size:12px;">
        <strong>${{esc(p.path_id)}}</strong>: <code>${{esc(p.start_node)}}</code> → <code>${{esc(p.target_node)}}</code><br/>
        <span style="color:#94a3b8;">${{esc(p.mechanism)}}</span>
      </div>
    `).join("");
  }}

  document.getElementById("tests-table").innerHTML =
    `<tr><th>ID</th><th>Category</th><th>Outcome</th><th>Rule/Ref</th></tr>` +
    b.tests.map(t => `<tr>
      <td><code>${{esc(t.test_id)}}</code><br/><span style="color:#94a3b8;font-size:11px;">${{esc(t.name)}}</span></td>
      <td>${{esc(t.category)}}</td>
      <td><span class="pill ${{t.passed?'pill-ok':'pill-bad'}}">${{esc(t.observed_outcome.toUpperCase())}}</span></td>
      <td><code>${{esc(t.rule_id || t.evidence_ref)}}</code></td>
    </tr>`).join("");

  document.getElementById("findings-panel").innerHTML = b.findings.map(f => `
    <div style="margin-bottom:10px;padding:8px 10px;background:#1e293b;border-radius:8px;font-size:12.5px;">
      <strong>${{esc(f.finding_id)}} · ${{esc(f.title)}}</strong>
      <span class="pill ${{f.status==='Remediated'?'pill-ok':(f.status==='Inconclusive'?'pill-warn':'pill-bad')}}">${{esc(f.status)}}</span>
      <div style="color:#cbd5e1;margin-top:4px;">${{esc(f.validation_result)}}</div>
    </div>
  `).join("");
}}

document.getElementById("scorecard-table").innerHTML =
  `<tr><th>Run</th><th>Network Policy</th><th>Identity Policy</th><th>Unexpected Cross-Zone</th><th>Modeled Tier-0 Pairs</th><th>Service Preservation</th><th>Evidence Coverage</th></tr>` +
  DATA.comparison.runs.map(r => `<tr>
    <td><strong>${{esc(r.run_id)}}</strong><br/><span style="color:#94a3b8;font-size:11px;">${{esc(r.run_label)}}</span></td>
    <td><code>${{esc(r.network_policy)}}</code> (${{esc(r.network_version)}})</td>
    <td><code>${{esc(r.identity_policy)}}</code> (${{esc(r.identity_version)}})</td>
    <td>${{r.unexpected_allowed}} / ${{r.total_deny_tests}}</td>
    <td>${{r.exposed_tier0_pairs}} / ${{r.total_tier0_pairs}} (${{r.active_paths}} paths)</td>
    <td>${{r.service_pass_rate_pct}}%</td>
    <td>${{r.evidence_coverage_pct}}%</td>
  </tr>`).join("");

if (DATA.drift_diff) {{
  const d = DATA.drift_diff;
  document.getElementById("drift-panel").innerHTML = `
    <h3>CI Policy Regression Gate (${{esc(d.candidate_run_id)}} vs ${{esc(d.baseline_run_id)}})</h3>
    <p><span class="pill ${{d.regression_detected?'pill-bad':'pill-ok'}}">${{d.regression_detected?'REGRESSION FLAGGED':'PASS'}}</span> ${{esc(d.summary)}}</p>
  `;
}}

renderTabs();
renderCurrentRun();
</script>
</body>
</html>
"""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html_doc, encoding="utf-8")


def _select_factorial_roles(
    bundles: list[dict[str, Any]],
) -> tuple[dict[str, Any], dict[str, Any] | None, dict[str, Any] | None, dict[str, Any]]:
    """Identify Baseline, Net-Hardened, ID-Hardened, and Final Retest bundles regardless of run_id naming."""
    run_a = next(
        (
            b
            for b in bundles
            if b["policy_versions"]["network_policy"] == "baseline"
            and b["policy_versions"]["identity_policy"] == "baseline"
        ),
        bundles[0],
    )
    run_d = bundles[-1]
    run_b = next(
        (
            b
            for b in bundles
            if b is not run_a
            and b is not run_d
            and b["policy_versions"]["network_policy"] == "hardened"
            and b["policy_versions"]["identity_policy"] == "baseline"
        ),
        None,
    )
    run_c = next(
        (
            b
            for b in bundles
            if b is not run_a
            and b is not run_d
            and b["policy_versions"]["network_policy"] == "baseline"
            and b["policy_versions"]["identity_policy"] == "hardened"
        ),
        None,
    )
    return run_a, run_b, run_c, run_d


def render_markdown_reports(
    bundles: list[dict[str, Any]],
    comparison: dict[str, Any],
    drift_diff: dict[str, Any] | None,
    topology: dict[str, Any],
    flow_matrix: dict[str, Any],
    out_dir: Path,
) -> None:
    """Write Segmentation Dossier, Enterprise Pentest Report, and Evidence Index."""
    run_a, run_b, run_c, run_d = _select_factorial_roles(bundles)

    # 1. Segmentation and Routing Dossier
    dossier_lines = [
        "# VANTAGE — Segmentation and Routing Dossier",
        "",
        "## 1. Topology & Boundary Architecture",
        f"- **Forest / Domain:** `{topology['forest']}` (`{topology['netbios_domain']}`)",
        "- **Central Router/Firewall:** `fw01` enforces Layer-3 forwarding between 5 isolated virtual segments (`default_forward_policy = drop`).",
        "- **Single-Homed DMZ Guarantee:** `dmz-web01` (`10.10.10.10`) has one interface in `Zone 1 · DMZ` (`eth1-dmz`), so every packet entering or leaving the DMZ crosses `fw01`.",
        "",
        "| Segment / Zone | Subnet | Tier | `fw01` Interface | Gateway | Hosts |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    hosts_by_zone: dict[str, list[str]] = {}
    for h in topology["hosts"]:
        hosts_by_zone.setdefault(h["zone"], []).append(f"`{h['id']}` ({h['ip']})")
    for z in topology["zones"]:
        dossier_lines.append(
            f"| {z['name']} | `{z['subnet']}` | {z['tier']} | `{z['firewall_interface']}` | `{z['firewall_gateway']}` | {', '.join(hosts_by_zone.get(z['name'], []))} |"
        )

    dossier_lines.extend(
        [
            "",
            "## 2. Intended Flow Matrix (Microsoft AD Firewall & Enterprise Access Model)",
            "",
            "| Rule ID | Action | Source -> Destination | Ports / Protocol | Business Purpose | Linked Tests |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for rule in flow_matrix["rules"]:
        dossier_lines.append(
            f"| `{rule['rule_id']}` | **{rule['action'].upper()}** | {rule['src_host']} -> {rule['dst_host']} | `{rule['ports']}` | {rule['business_purpose']} | {', '.join(rule['test_ids'])} |"
        )

    run_headers = [
        f"{b['run_id']} ({b['policy_versions']['network_policy']}/{b['policy_versions']['identity_policy']})"
        for b in bundles
    ]
    header_row = "| Test ID | Flow | Expected | " + " | ".join(run_headers) + " | Attribution |"
    sep_row = "| :--- | :--- | :--- | " + " | ".join(":---" for _ in bundles) + " | :--- |"

    dossier_lines.extend(
        [
            "",
            f"## 3. Intended vs. Observed Network Matrix Across Supplied Runs ({len(bundles)} run(s))",
            "",
            header_row,
            sep_row,
        ]
    )
    test_order = [t["test_id"] for t in run_a["tests"] if t["category"] in {"deny_cross_zone", "approved_workflow"}]
    for tid in test_order:
        t0 = next(t for t in run_a["tests"] if t["test_id"] == tid)
        cols = []
        for cb in bundles:
            ct = next((t for t in cb["tests"] if t["test_id"] == tid), None)
            if ct is None:
                cols.append("missing")
            else:
                cols.append(f"{ct['observed_outcome']} (`{ct.get('rule_id') or '-'}`)")
        t_end = next((t for t in run_d["tests"] if t["test_id"] == tid), t0)
        attr = (
            f"{t0.get('rule_id') or '-'} -> {t_end.get('rule_id') or '-'}"
            if t0.get("rule_id") != t_end.get("rule_id")
            else t0["notes"]
        )
        dossier_lines.append(
            f"| `{tid}` | `{t0['source']} -> {t0['destination']}` (`{t0['protocol_port']}`) | `{t0['expected_outcome']}` | {' | '.join(cols)} | {attr} |"
        )

    dossier_lines.extend(
        [
            "",
            "## 4. Representative Packet Path Traces",
            "See visual diagram: [routing-packet-trace.svg](./routing-packet-trace.svg) and [architecture-zones-and-tiers.svg](./architecture-zones-and-tiers.svg).",
            "",
        ]
    )
    traces = run_d["config_snapshots"].get("pcap_summary", {}).get("traces", [])
    if traces:
        for trace in traces:
            dossier_lines.append(
                f"- **`{trace['trace_id']}` ({trace['flow']}):** `{trace['src_ip']} -> {trace['dst_ip']}:{trace['port']}` | Observed interfaces: `{' -> '.join(trace['observed_interfaces'])}` | Verdict: **{trace['verdict']}** (`{trace['matched_rule']}`)"
            )
    else:
        dossier_lines.append(
            f"- No interface packet traces (`pcap-summary.json`) supplied for `{run_d['run_id']}`; boundary attribution derives from `fw-flows.log`."
        )

    (out_dir / "segmentation-and-routing-dossier.md").write_text("\n".join(dossier_lines) + "\n", encoding="utf-8")

    # 2. Enterprise Penetration Testing and Remediation Report
    adcs_before = run_a["config_snapshots"]["adcs_template"]
    adcs_after = run_d["config_snapshots"]["adcs_template"]
    acl_before = run_a["config_snapshots"]["directory_acl"]
    acl_after = run_d["config_snapshots"]["directory_acl"]
    gpo_before = run_a["config_snapshots"]["gpo_tier0_isolation"]
    gpo_after = run_d["config_snapshots"]["gpo_tier0_isolation"]

    modes = sorted({b["evidence_mode"] for b in bundles})
    modes_str = ", ".join(f"`{m}`" for m in modes)
    md = run_d["metrics"]
    unexp_d = md["unexpected_cross_zone_reachability"]["unexpected_allowed"]
    tot_deny_d = md["unexpected_cross_zone_reachability"]["total_deny_tests"]
    inc_deny_d = md["unexpected_cross_zone_reachability"].get("inconclusive_count", 0)
    exp_d = md["modeled_tier0_exposure"]["exposed_pairs"]
    tot_pairs_d = md["modeled_tier0_exposure"]["total_pairs"]
    svc_pct_d = md["service_preservation"]["pass_rate_pct"]
    svc_pass_d = md["service_preservation"]["passed"]
    svc_tot_d = md["service_preservation"]["total"]
    cov_pct_d = md["evidence_coverage"]["coverage_pct"]
    tot_inc_d = sum(1 for t in run_d["tests"] if t.get("observed_outcome") == "inconclusive")

    single_control_notes: list[str] = []
    if run_b is not None:
        mb = run_b["metrics"]
        single_control_notes.append(
            f"network hardening alone (`{run_b['run_id']}`: "
            f"`{mb['unexpected_cross_zone_reachability']['unexpected_allowed']}/{mb['unexpected_cross_zone_reachability']['total_deny_tests']}` unexpected network flows, "
            f"`{mb['modeled_tier0_exposure']['exposed_pairs']}/{mb['modeled_tier0_exposure']['total_pairs']}` Tier-0 identity pairs exposed)"
        )
    if run_c is not None:
        mc = run_c["metrics"]
        single_control_notes.append(
            f"identity hardening alone (`{run_c['run_id']}`: "
            f"`{mc['modeled_tier0_exposure']['exposed_pairs']}/{mc['modeled_tier0_exposure']['total_pairs']}` modeled Tier-0 pairs, "
            f"`{mc['unexpected_cross_zone_reachability']['unexpected_allowed']}/{mc['unexpected_cross_zone_reachability']['total_deny_tests']}` unexpected cross-zone flows)"
        )
    prefix_clause = (
        "Comparing single-layer controls shows " + "; ".join(single_control_notes) + ". "
        if single_control_notes
        else ""
    )

    if unexp_d == 0 and inc_deny_d == 0 and exp_d == 0 and svc_pct_d == 100.0 and cov_pct_d == 100.0 and tot_inc_d == 0:
        final_finding_summary = (
            f"{prefix_clause}Final run `{run_d['run_id']}` achieves **{unexp_d}/{tot_deny_d} unexpected cross-zone flows**, "
            f"**{exp_d}/{tot_pairs_d} modeled Tier-0 exposure**, **{svc_pct_d}% service preservation ({svc_pass_d}/{svc_tot_d} approved workflows passing)**, "
            f"and **{cov_pct_d}% edge evidence coverage**."
        )
    else:
        final_finding_summary = (
            f"{prefix_clause}Final run `{run_d['run_id']}` **did not achieve full remediation**: "
            f"**{unexp_d}/{tot_deny_d} unexpected cross-zone flows** ({inc_deny_d} inconclusive), "
            f"**{exp_d}/{tot_pairs_d} modeled Tier-0 exposure**, "
            f"**{svc_pct_d}% service preservation ({svc_pass_d}/{svc_tot_d} approved workflows passing)**, "
            f"**{cov_pct_d}% edge evidence coverage**, and **{tot_inc_d} total inconclusive test(s)**."
        )

    report_lines = [
        "# VANTAGE — Enterprise Penetration Testing and Remediation Report",
        "",
        "## 1. Executive Summary",
        f"- **Research Question:** {run_a['research_question']}",
        f"- **Evidence Provenance Note:** Rendered run set uses `evidence_mode` = {modes_str} ({run_d['provenance_notice']}).",
        f"- **Key Finding:** {final_finding_summary}",
        "",
        "## 2. Run Comparison Scorecard",
        "",
        "| Run | Network Policy | Identity Policy | Unexpected Cross-Zone | Modeled Tier-0 Pairs | Service Preservation | Evidence Coverage |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for r in comparison["runs"]:
        report_lines.append(
            f"| `{r['run_id']}` ({r['run_label']}) | `{r['network_policy']}` (`{r['network_version']}`) | `{r['identity_policy']}` (`{r['identity_version']}`) | {r['unexpected_allowed']} / {r['total_deny_tests']} | {r['exposed_tier0_pairs']} / {r['total_tier0_pairs']} ({r['active_paths']} paths) | {r['service_pass_rate_pct']}% | {r['evidence_coverage_pct']}% |"
        )

    report_lines.extend(
        [
            "",
            "## 3. Scope, Starting Conditions, and Explicit Assumptions",
            "- **In-Scope Starting Conditions:** Assumed DMZ foothold (`dmz-web01`), low-privilege Corporate user (`CORP\\j.miller`), and Corporate support identity (`CORP\\l.ortiz`).",
            "- **Explicit Modeling Assumption (`EV-ASSUMP-DMZ-CORP`):** When `fw01` permits lateral reachability from `dmz-web01` to `corp-wks01` (`E02`), the graph explicitly labels edges `E05` and `E06` as `assumed` pivots to active workstation sessions (`j.miller` / `l.ortiz`). Blocking `E02` severs the DMZ foothold chain cleanly.",
            "- **Visual Comparison:** [attack-path-baseline-vs-hardened.svg](./attack-path-baseline-vs-hardened.svg) and [index.html](./index.html).",
            "",
            "## 4. Detailed Findings & Remediation Retest",
        ]
    )
    for f_base in run_a["findings"]:
        fid = f_base["finding_id"]
        f_retest = next((x for x in run_d["findings"] if x["finding_id"] == fid), f_base)
        report_lines.extend(
            [
                f"### {fid} · {f_base['title']}",
                f"- **Severity:** {f_base['severity']} | **Baseline ({run_a['run_id']}) Status:** {f_base['status']} -> **Retest ({run_d['run_id']}):** **{f_retest['status']}**",
                f"- **Affected Assets:** {', '.join(f'`{a}`' for a in f_base['affected_assets'])}",
                f"- **Root Cause:** {f_base['root_cause']}",
                f"- **Observed Evidence Refs:** {', '.join(f'`{r}`' for r in f_base['observed_evidence_refs'])}",
                f"- **Modeled Impact:** {f_base['modeled_impact']}",
                f"- **Remediation Owner & Order:** {f_base['remediation_owner']} (Order #{f_base['implementation_order']})",
                f"- **Rollback Plan:** {f_base['rollback_step']}",
                f"- **Baseline Validation ({run_a['run_id']}):** {f_base['validation_result']}",
                f"- **Retest Validation ({run_d['run_id']}):** {f_retest['validation_result']}",
                "",
            ]
        )

    report_lines.extend(
        [
            "## 5. Reviewable Configuration Diffs (Before vs. After)",
            "",
            "### 5.1 AD CS Template `Vantage-UserAuth` Diff",
            f"| Attribute | {run_a['run_id']} | {run_d['run_id']} |",
            "| :--- | :--- | :--- |",
            f"| `EnrolleeSuppliesSubject` (`CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`) | `{adcs_before.get('enrollee_supplies_subject')}` | `{adcs_after.get('enrollee_supplies_subject')}` |",
            f"| `SubjectFromDirectory` | `{adcs_before.get('subject_from_directory')}` | `{adcs_after.get('subject_from_directory')}` |",
            f"| `ClientAuthentication` EKU (`1.3.6.1.5.5.7.3.2`) | `{adcs_before.get('client_authentication_eku')}` | `{adcs_after.get('client_authentication_eku')}` |",
            f"| `EnrollmentPrincipals` | `{adcs_before.get('enrollment_principals')}` | `{adcs_after.get('enrollment_principals')}` |",
            "",
            "### 5.2 Secondary Directory ACL Diff (`OU=Tier0,DC=corp,DC=vantage,DC=local`)",
            f"- **Before ({run_a['run_id']}):** `{acl_before.get('overbroad_aces')}`",
            f"- **After ({run_d['run_id']}):** `{acl_after.get('overbroad_aces')}`",
            "",
            "### 5.3 Pilot GPO Diff (`GPO-Tier0-Logon-Isolation`)",
            f"- **Before ({run_a['run_id']}):** `linked={gpo_before.get('linked')}`, `deny_interactive_logon_on_wks={gpo_before.get('deny_interactive_logon_on_wks')}`",
            f"- **After ({run_d['run_id']}):** `linked={gpo_after.get('linked')}`, `deny_interactive_logon_on_wks={gpo_after.get('deny_interactive_logon_on_wks')}`, `protected_users_enforced={gpo_after.get('protected_users_enforced')}`",
            "",
            "## 6. Kerberos Telemetry Study Summary (v1)",
            "- Event `4768` (AS-REQ TGT), `4769` (TGS-REQ service ticket), and `4624` (Logon) are captured during `T-17` on `dc01` to establish normal Kerberos authentication baselines alongside AD CS issuance logs (`4886`/`4887`). See `docs/kerberos-telemetry-study.md` for full field-level breakdown.",
            "",
        ]
    )

    if drift_diff is not None:
        report_lines.extend(
            [
                "## 7. Post-Retest Regression Verification",
                f"- **Regression Candidate:** `{drift_diff['candidate_run_id']}` compared against hardened baseline `{drift_diff['baseline_run_id']}`.",
                f"- **Gate Result:** `regression_detected = {drift_diff['regression_detected']}` — {drift_diff['summary']}",
                f"- **Newly Allowed Deny Tests:** `{drift_diff['newly_allowed_deny_tests']}`",
                f"- **Changed Edges:** `{drift_diff['changed_edges']}`",
                "",
            ]
        )

    (out_dir / "enterprise-pentest-and-remediation-report.md").write_text("\n".join(report_lines) + "\n", encoding="utf-8")

    # 3. Evidence Index
    ev_index_payload = []
    ev_lines = [
        "# VANTAGE — Evidence Index",
        "",
        "| Run ID | Evidence Ref | Source Type | File Path | Provenance | Summary |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for b in bundles:
        for ev in b["evidence_index"]:
            ev_index_payload.append({"run_id": b["run_id"], **ev})
            ev_lines.append(
                f"| `{b['run_id']}` | `{ev['evidence_ref']}` | `{ev['source_type']}` | `{ev['file_path']}` | `{ev['provenance']}` | {ev['summary']} |"
            )
    (out_dir / "evidence-index.md").write_text("\n".join(ev_lines) + "\n", encoding="utf-8")
    write_json(out_dir / "evidence-index.json", {"runs": ev_index_payload})


def render_portfolio(
    run_paths: list[Path],
    out_dir: Path,
    topology_path: Path,
    flow_matrix_path: Path,
    drift_pair: tuple[Path, Path] | None = None,
) -> dict[str, Any]:
    """Generate the complete portfolio release directory from validated run bundles."""
    out_dir.mkdir(parents=True, exist_ok=True)
    bundles = [load_json(resolve_bundle_path(p)) for p in run_paths]
    topology = load_json(topology_path)
    flow_matrix = load_json(flow_matrix_path)
    comparison = compare_runs(run_paths, out_dir=out_dir)

    drift_diff: dict[str, Any] | None = None
    if drift_pair is not None:
        drift_diff = diff_runs(drift_pair[0], drift_pair[1])
        write_json(out_dir / "regression-diff.json", drift_diff)

    run_a, _, _, run_d = _select_factorial_roles(bundles)

    render_baseline_vs_hardened_svg(run_a, run_d, out_dir / "attack-path-baseline-vs-hardened.svg")
    render_zones_and_tiers_svg(out_dir / "architecture-zones-and-tiers.svg")
    render_routing_trace_svg(out_dir / "routing-packet-trace.svg")
    render_mermaid_files(run_a, run_d, out_dir)
    render_html_dashboard(bundles, comparison, drift_diff, out_dir / "index.html")
    render_markdown_reports(bundles, comparison, drift_diff, topology, flow_matrix, out_dir)

    manifest = {
        "generated_artifacts": sorted(p.name for p in out_dir.iterdir() if p.is_file()),
        "run_ids": [b["run_id"] for b in bundles],
    }
    write_json(out_dir / "release-manifest.json", manifest)
    return manifest
