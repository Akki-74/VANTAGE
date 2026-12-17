# VANTAGE — Segmented Enterprise & Active Directory Attack-Path Lab

VANTAGE is a standalone, offline-reproducible enterprise security engineering lab and analytical toolkit designed around a single controlled experiment: **hold the enterprise topology constant, toggle network segmentation and Active Directory/AD CS controls independently across four runs, and measure which modeled paths to Tier-0 remain while proving legitimate business workflows still pass.**

## Research Question

> *Under which combinations of network reachability and Active Directory permissions can an assumed DMZ foothold create a modeled path to Tier-0, and which controls remove that path while preserving legitimate services?*

## Quickstart (Offline Standalone Demo)

From the repository root (Python 3.11+, zero external runtime dependencies required):

```powershell
# Optional editable install (offline-safe)
pip install --no-build-isolation --no-deps -e .

# Validate all 5 run bundles (Runs A-D + Drift E) and regenerate portfolio deliverables in dist/
python -m vantage.cli demo --out dist

# Run automated test suite
pytest
```

Open [dist/index.html](./dist/index.html) in any browser offline to explore the interactive fixed-layout before/after attack-path graph, inspect individual edge evidence references, and compare the 4-run scorecard.

## The Four-Run Factorial Experiment

| Run | Network Policy | Identity Policy | Unexpected Cross-Zone | Modeled Tier-0 Pairs | Service Preservation | Evidence Coverage |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: |
| **A · Baseline** | `baseline` | `baseline` | `6 / 6` | `9 / 9` (`14` paths) | `100%` (`6/6`) | `100%` |
| **B · Network Hardened** | `hardened` | `baseline` | `0 / 6` | `6 / 9` (`6` paths) | `100%` (`6/6`) | `100%` |
| **C · Identity Hardened** | `baseline` | `hardened` | `6 / 6` | `0 / 9` (`0` paths) | `100%` (`6/6`) | `100%` |
| **D · Combined Controls** | `hardened` | `hardened` | `0 / 6` | `0 / 9` (`0` paths) | `100%` (`6/6`) | `100%` |

- **Run B proves why network segmentation alone is insufficient:** Blocking DMZ-to-Corporate and DMZ-to-Tier-0 cuts off the DMZ foothold (`dmz-web01 -> 0` Tier-0 paths), yet low-privilege Corporate identities (`CORP\j.miller`, `CORP\l.ortiz`) still escalate to Tier-0 over *legitimately permitted* AD CS RPC and AD DS LDAP ports (`6/9` pairs exposed).
- **Run C proves why identity hardening alone is insufficient:** Remediating AD CS `Vantage-UserAuth`, removing `OU=Tier0` `WriteDacl`, and enforcing Tier-0 logon isolation drops modeled AD/AD CS paths to `0/9`, yet `6/6` boundary deny tests remain wide open (`dmz-web01 -> corp-wks01/ca01/dc01` and `corp-wks01 -> dc01/ca01` RDP/WinRM).
- **Run D proves combined defense-in-depth:** Eliminates unexpected cross-zone reachability (`0/6`) and modeled Tier-0 exposure (`0/9`) while preserving `100%` of legitimate business workflows (`ext-client` HTTPS, domain sign-in, GPO refresh, authorized `CORP\enroll-valid` certificate enrollment, PAW Tier-0 admin, and log collection) with `100%` edge evidence coverage.

## Repository Layout

- `schemas/` — Versioned JSON contracts (`vantage-run.v1`, `vantage-test-matrix.v1`, `vantage-diff.v1`) for local reports, CI drift gates, and SIEM/dashboard integrations
- `configs/` — Three-zone topology (`topology.json`), allowed-flow matrix (`allowed-flow-matrix.json`), fixed 17-test suite (`test-matrix.json`), and policy snapshots
- `src/vantage/` — Pure-Python CLI (`validate`, `analyze`, `probe`, `ingest`, `compare`, `diff`, `render`, `demo`)
- `runs/` — Versioned Runs A–D + post-retest drift Run E (`raw/` telemetry fixtures explicitly labeled `synthetic` + ingested `bundle.json`)
- `lab/` — Hyper-V virtual switches, `nftables` baseline/hardened configs, DMZ HTTPS service, AD DS / AD CS / GPO / audit PowerShell provisioning, live evidence collectors, and rollback scripts
- `docs/` — Architecture, build/reset guide, Kerberos telemetry study, 5-minute interview walkthrough, CI integration guide, and 8-week tracker
- `dist/` — Generated offline portfolio package (`index.html`, SVGs, Mermaid diagrams, Segmentation & Routing Dossier, Enterprise Pentest & Remediation Report, Evidence Index)
- `tests/` — Pytest verification suite covering schema contracts, graph solver, live loopback probe tests, raw ingestion, CI regression detection, and end-to-end rendering
