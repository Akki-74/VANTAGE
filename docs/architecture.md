# VANTAGE Architecture — Zones, Tiers, and Modeling Boundaries

## 1. Layered Design: Network Zones vs. Administrative Tiers

VANTAGE explicitly separates **Layer 1 (Network Segmentation)** from **Layer 2 (Administrative Privilege Tiers)** in alignment with Microsoft's Active Directory Firewall Requirements and Enterprise Access Model:

1. **Layer 1 · Network Segmentation (`fw01`):**
   - `External (198.51.100.0/24)` -> `eth0-ext`
   - `Zone 1 · DMZ (10.10.10.0/24)` -> `eth1-dmz` (hosts single-homed `dmz-web01`)
   - `Zone 2 · Corporate (10.20.20.0/24)` -> `eth2-corp` (hosts `corp-wks01`)
   - `Zone 3 · Tier-0 (10.30.30.0/24)` -> `eth3-tier0` (hosts `dc01` and separate `ca01`)
   - `Shared Infra (10.99.0.0/24)` -> `eth4-mgmt` (hosts `adm-paw01` and `log01`)

2. **Layer 2 · Administrative Privilege Boundaries:**
   - **Tier-0:** `dc01`, `ca01`, `adm-paw01`, `OU=Tier0`, `CORP\Domain Admins`, `CORP\t0-admin`
   - **Tier-1:** `corp-wks01`, `CORP\j.miller`, `CORP\l.ortiz`, `CORP\enroll-valid`
   - **Tier-2:** `dmz-web01` (non-domain perimeter Linux web host)

## 2. Why `dmz-web01` Is Single-Homed in v1

Keeping `dmz-web01` single-homed (`10.10.10.10/24` with default gateway `10.10.10.1`) ensures there are no multi-homed bypass paths around `fw01`. Every packet entering or leaving the DMZ traverses `eth1-dmz` on `fw01`, making every observed flow attributable to a specific rule ID and interface pair.

## 3. Edge Classification & Explicit Modeling Assumptions

Every edge in the VANTAGE attack-path graph carries one of three strict epistemic labels (`100%` target coverage):

| Claim Type | Meaning | Example in VANTAGE |
| :--- | :--- | :--- |
| **`observed`** | Measured directly from firewall forwarding logs, benign TCP/HTTPS probes, or multi-interface packet captures | `E01` (`ext-client -> dmz-web01:443`), `E02` (`dmz-web01 -> corp-wks01`) |
| **`inferred`** | Evaluated from read-only directory/AD CS/GPO configuration exports without executing destructive exploits | `E09` (`j.miller -> adcs:Vantage-UserAuth`), `E11` (`l.ortiz -> OU=Tier0 WriteDacl`) |
| **`assumed`** | Explicit starting condition or pivot assumption linking separate initial states | `E05` / `E06` (`corp-wks01 -> j.miller / l.ortiz` workstation session pivot when lateral ports are open) |

Separating **observed** reachability from **inferred** directory risk and **assumed** pivots makes every Tier-0 claim auditable and prevents inflating graph paths beyond what evidence supports.
