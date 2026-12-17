# VANTAGE Lab Build & Orchestration Scripts (`lab/`)

This directory contains every provisioning, firewall, Active Directory, AD CS, auditing, evidence collection, and rollback script required to stand up the physical/virtual VANTAGE lab offline once OS installation media are staged.

## 1. Minimum VM Inventory & Sizing

| VM | Role | OS | vCPU | RAM | Disk | NIC / Switch | Static IP |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `fw01` | Central L3 Router & Firewall | Debian 12 | 2 | 1 GB | 20 GB | 5 NICs (`EXT`, `DMZ`, `CORP`, `TIER0`, `MGMT`) | `.1` on each subnet |
| `ext-client` | External Test Client | Ubuntu 24.04 | 1 | 1 GB | 20 GB | `Vantage-EXT` | `198.51.100.20/24` |
| `dmz-web01` | Single-homed DMZ Web Host | Ubuntu 24.04 | 1 | 1 GB | 20 GB | `Vantage-DMZ` | `10.10.10.10/24` |
| `corp-wks01` | Domain-Joined Workstation | Windows 11 Ent | 2 | 4 GB | 40 GB | `Vantage-CORP` | `10.20.20.20/24` |
| `dc01` | Forest Root DC (`corp.vantage.local`) | Windows Server 2022 | 2 | 4 GB | 50 GB | `Vantage-TIER0` | `10.30.30.10/24` |
| `ca01` | Separate Enterprise Root CA | Windows Server 2022 | 2 | 2 GB | 40 GB | `Vantage-TIER0` | `10.30.30.20/24` |
| `adm-paw01` | Designated Tier-0 PAW | Windows 11 Ent | 2 | 4 GB | 40 GB | `Vantage-MGMT` | `10.99.0.10/24` |
| `log01` | Central Syslog / WEF Collector | Ubuntu 24.04 | 2 | 2 GB | 40 GB | `Vantage-MGMT` | `10.99.0.20/24` |

> **Resource-constrained option:** If host RAM is limited (e.g., 16 GB), run `ext-client` and `log01` as lightweight Debian/Ubuntu minimal VMs (512 MB RAM each) and snapshot `adm-paw01` or share a dedicated management host IP in `10.99.0.0/24`. Keep `dc01` and `ca01` as separate VMs per v1 specification.

## 2. Execution Order

1. **Hypervisor Switches (Host PowerShell as Admin):** `lab/hypervisor/New-VantageLabSwitches.ps1`
2. **Router/Firewall (`fw01`):** Copy `lab/firewall/*` -> enable IP forwarding -> run `apply-fw-policy.sh baseline`
3. **DMZ & External (`dmz-web01`, `ext-client`):** Run `lab/dmz/setup-dmz-web.sh` on `dmz-web01` and `lab/external/run-external-checks.sh` on `ext-client`
4. **Tier-0 AD DS & AD CS (`dc01`, `ca01`):** Run `01-Deploy-ADDS-Forest.ps1` on `dc01`, join `ca01`/`corp-wks01`/`adm-paw01` to `corp.vantage.local`, then run `02-Deploy-ADCS-And-Templates.ps1`, `03-Configure-Secondary-ACL-And-GPO.ps1`, and `04-Enable-Audit-And-WEF.ps1`
5. **Snapshot Clean Baseline:** Take VM checkpoints (`Clean-Run-A-Baseline`) before collecting runs
6. **Collect Evidence Across Runs A, B, C, D:** Run `collect-fw-and-pcap.sh` on `fw01`, `vantage probe` from `ext-client`/`dmz-web01`/`corp-wks01`, and `Export-VantageAdEvidence.ps1` on `dc01`/`ca01`, then run `vantage ingest`
7. **Remediate & Retest:** Use `apply-fw-policy.sh hardened` and `Invoke-VantageRemediation.ps1 -Mode Hardened`
