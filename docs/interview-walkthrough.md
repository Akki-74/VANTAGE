# VANTAGE — 5-Minute Interview Walkthrough Script

Use this structured walkthrough to demonstrate VANTAGE end-to-end—from baseline telemetry and policy attribution through remediation, legitimate workflow proof, and regression testing.

## Step 1 · Frame the Experiment (45 seconds)
- *"VANTAGE holds a single-forest, three-zone enterprise topology constant while toggling network segmentation and Active Directory/AD CS controls independently across four runs (A–D)."*
- Show [architecture-zones-and-tiers.svg](../dist/architecture-zones-and-tiers.svg) to highlight why **Network Zones** (`fw01`) and **Privilege Tiers** (Enterprise Access Model) are modeled as separate layers, and why `dmz-web01` is single-homed.

## Step 2 · Show Baseline Evidence & Epistemic Honesty (60 seconds)
- Open [dist/index.html](../dist/index.html) on **Run A (`run-A-baseline`)**.
- Point to the KPI cards (`6/6` unexpected cross-zone flows, `9/9` Tier-0 exposure pairs) and click edge `E02` (`observed` fw01 log), `E05` (`assumed` DMZ-to-Corporate pivot), and `E09` (`inferred` AD CS `Vantage-UserAuth` with `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` + `Domain Users`).
- Explain the distinction between **what the lab observed**, **what it inferred from config exports**, and **what it explicitly modeled as an assumption**.

## Step 3 · Show Why Neither Control Alone Is Enough (60 seconds)
- Switch to **Run B (`run-B-network-hardened`)**: `fw01` cuts DMZ reachability to `0/6` unexpected flows (`dmz-web01` paths drop to `0`), **yet `6/9` Tier-0 pairs remain exposed** because Corporate workstations legitimately need CA RPC (`135/tcp`) and AD DS ports (`88/389/445`).
- Switch to **Run C (`run-C-identity-hardened`)**: AD CS and `OU=Tier0` `WriteDacl` fixes eliminate modeled AD escalation (`0/9`), **yet `6/6` network deny tests remain open** across the DMZ and Tier-0 admin planes.

## Step 4 · Show Combined Controls + Service Preservation (60 seconds)
- Switch to **Run D (`run-D-combined-hardened`)** or view [attack-path-baseline-vs-hardened.svg](../dist/attack-path-baseline-vs-hardened.svg).
- Show **0/6 unexpected flows**, **0/9 modeled Tier-0 pairs**, **100% evidence coverage**, and **100% service preservation**—including both `T-10` (authorized `CORP\enroll-valid` certificate issued) and `T-13` (out-of-scope `CORP\j.miller` denied), plus `T-11` (PAW Tier-0 admin preserved).

## Step 5 · Show CI Policy Drift & Regression Gate (35 seconds)
- Run in terminal:
  ```powershell
  python -m vantage.cli diff runs\run-D-combined-hardened runs\run-E-drift-regression --fail-on-regression
  ```
- Point out exit code `2` and structured JSON showing `newly_allowed_deny_tests: ["T-01"]` and `changed_edges: ["E02"]` when `FW-DMZ-ALLOW-CORP-OPS` is accidentally restored.
