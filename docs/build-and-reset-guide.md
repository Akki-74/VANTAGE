# VANTAGE Offline Build, Snapshot & Reset Guide

This guide walks through standing up the physical/virtual VANTAGE lab from staged OS media, running the 4-configuration experiment offline, collecting live evidence into `vantage ingest`, and proving clean rebuild reproducibility.

## 1. Prerequisites (Staged Offline Before Disabling Internet)

- Windows 11 Pro/Enterprise or Windows Server host with Hyper-V enabled (or VirtualBox/VMware Workstation equivalent)
- Staged ISO images:
  - `debian-12-netinst.iso` (or pre-staged Debian 12 image with `nftables`, `tcpdump`, `python3`)
  - `ubuntu-24.04-live-server-amd64.iso` (for `dmz-web01`, `ext-client`, `log01`)
  - Windows Server 2022 Evaluation / licensed ISO (for `dc01`, `ca01`)
  - Windows 11 Enterprise Evaluation / licensed ISO (for `corp-wks01`, `adm-paw01`)
- Cloned VANTAGE repository staged offline (no external PyPI dependencies required by `vantage`).

## 2. Step-by-Step Build Checklist

1. **Create Private Virtual Switches (Host PowerShell as Admin):**
   ```powershell
   .\lab\hypervisor\New-VantageLabSwitches.ps1 -WhatIf
   .\lab\hypervisor\New-VantageLabSwitches.ps1
   ```
2. **Deploy `fw01` (Debian 12, 5 NICs):**
   - Attach NICs in order to `Vantage-EXT`, `Vantage-DMZ`, `Vantage-CORP`, `Vantage-TIER0`, `Vantage-MGMT`.
   - Assign `.1/24` static IPs per [configs/topology.json](../configs/topology.json).
   - Enable forwarding and apply baseline policy: `sudo bash lab/firewall/apply-fw-policy.sh baseline`.
3. **Deploy `dmz-web01` (Single-Homed) & `ext-client`:**
   - Attach `dmz-web01` to `Vantage-DMZ` (`10.10.10.10/24`, GW `10.10.10.1`), run `sudo bash lab/dmz/setup-dmz-web.sh`.
   - Attach `ext-client` to `Vantage-EXT` (`198.51.100.20/24`, GW `198.51.100.1`), run `bash lab/external/run-external-checks.sh`.
4. **Deploy Tier-0 (`dc01` + separate `ca01`) & Corporate (`corp-wks01`) + PAW (`adm-paw01`):**
   - On `dc01` (`10.30.30.10`, GW `10.30.30.1`): run `lab/ad-tier0/01-Deploy-ADDS-Forest.ps1`, reboot, then re-run with `-CreateIdentitiesOnly`.
   - Join `ca01`, `corp-wks01`, and `adm-paw01` to `corp.vantage.local` (DNS pointed to `10.30.30.10`).
   - On `ca01`: run `02-Deploy-ADCS-And-Templates.ps1 -Mode InstallCA`, duplicate `User` template as `Vantage-UserAuth`, then run `-Mode Baseline`.
   - On `dc01`: run `03-Configure-Secondary-ACL-And-GPO.ps1 -Mode Baseline`, and run `04-Enable-Audit-And-WEF.ps1` on both `dc01` and `ca01`.
5. **Verify Baseline Prerequisites & Snapshot:**
   - Confirm `w32tm /query /status` sync across AD hosts.
   - Verify normal sign-in (`j.miller` on `corp-wks01`), `gpupdate /force`, and `certutil` enrollment before taking Hyper-V checkpoint **`Clean-Run-A-Baseline`**.

## 3. Running All Four Configurations & Ingesting Live Evidence

For each run (`live-run-A`, `live-run-B`, `live-run-C`, `live-run-D`):
1. Set network policy on `fw01` (`baseline` or `hardened`) via `apply-fw-policy.sh`.
2. Set identity policy on `dc01`/`ca01` (`Baseline` or `Hardened`) via `lab/remediation/Invoke-VantageRemediation.ps1`.
3. Run probes (`vantage probe`), `collect-fw-and-pcap.sh`, and `Export-VantageAdEvidence.ps1` into `runs/<run>/raw/`.
4. Ingest, validate, and regenerate deliverables completely offline:
   ```powershell
   python -m vantage.cli ingest --raw-dir runs\live-run-A\raw --out runs\live-run-A
   python -m vantage.cli render runs\live-run-A runs\live-run-B runs\live-run-C runs\live-run-D --out dist-live
   ```

## 4. Reset, Restore, and Regression Verification

To prove rebuild independence before release:
1. Revert all VMs to `Clean-Run-A-Baseline` (or rebuild from documented scripts).
2. Re-apply Run D controls (`apply-fw-policy.sh hardened` + `Invoke-VantageRemediation.ps1 -Mode Hardened`).
3. Verify all critical tests pass (`T-01..T-17`), then test regression detection in a disposable snapshot by restoring `FW-DMZ-ALLOW-CORP-OPS` and running `vantage diff --fail-on-regression`.
