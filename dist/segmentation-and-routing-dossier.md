# VANTAGE — Segmentation and Routing Dossier

## 1. Topology & Boundary Architecture
- **Forest / Domain:** `corp.vantage.local` (`CORP`)
- **Central Router/Firewall:** `fw01` enforces Layer-3 forwarding between 5 isolated virtual segments (`default_forward_policy = drop`).
- **Single-Homed DMZ Guarantee:** `dmz-web01` (`10.10.10.10`) has one interface in `Zone 1 · DMZ` (`eth1-dmz`), so every packet entering or leaving the DMZ crosses `fw01`.

| Segment / Zone | Subnet | Tier | `fw01` Interface | Gateway | Hosts |
| :--- | :--- | :--- | :--- | :--- | :--- |
| External | `198.51.100.0/24` | External | `eth0-ext` | `198.51.100.1` | `ext-client` (198.51.100.20) |
| Zone 1 · DMZ | `10.10.10.0/24` | Tier-2 | `eth1-dmz` | `10.10.10.1` | `dmz-web01` (10.10.10.10) |
| Zone 2 · Corporate | `10.20.20.0/24` | Tier-1 | `eth2-corp` | `10.20.20.1` | `corp-wks01` (10.20.20.20) |
| Zone 3 · Tier-0 | `10.30.30.0/24` | Tier-0 | `eth3-tier0` | `10.30.30.1` | `dc01` (10.30.30.10), `ca01` (10.30.30.20) |
| Shared Infra | `10.99.0.0/24` | Control-Infra | `eth4-mgmt` | `10.99.0.1` | `fw01` (10.99.0.1), `adm-paw01` (10.99.0.10), `log01` (10.99.0.20) |

## 2. Intended Flow Matrix (Microsoft AD Firewall & Enterprise Access Model)

| Rule ID | Action | Source -> Destination | Ports / Protocol | Business Purpose | Linked Tests |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FW-EXT-ALLOW-DMZ-WEB` | **ALLOW** | ext-client (198.51.100.20) -> dmz-web01 (10.10.10.10) | `443/tcp` | Public-facing HTTPS access to the enterprise perimeter web portal. | T-07 |
| `FW-CORP-ALLOW-DC-ADDS` | **ALLOW** | corp-wks01 (10.20.20.20) -> dc01 (10.30.30.10) | `53/tcp+udp, 88/tcp+udp, 135/tcp, 389/tcp+udp, 445/tcp, 464/tcp+udp, 636/tcp, 49152-65535/tcp` | Required Microsoft AD DS domain join, DNS, Kerberos authentication, LDAP/S directory lookup, and GPO SYSVOL retrieval. | T-08, T-09, T-17 |
| `FW-CORP-ALLOW-CA-ENROLL` | **ALLOW** | corp-wks01 (10.20.20.20) -> ca01 (10.30.30.20) | `135/tcp, 49152-65535/tcp` | Required DCOM/RPC certificate autoenrollment and renewal from corporate workstations to Enterprise CA. | T-10, T-13 |
| `FW-PAW-ALLOW-T0-ADMIN` | **ALLOW** | adm-paw01 (10.99.0.10) -> dc01, ca01 (10.30.30.10, 10.30.30.20) | `3389/tcp, 5986/tcp, 135/tcp, 445/tcp` | Designated Tier-0 administration path from dedicated PAW for DC and AD CS lifecycle management. | T-11 |
| `FW-ALLOW-LOG-FORWARD` | **ALLOW** | dmz-web01, corp-wks01, dc01, ca01 -> log01 (10.99.0.20) | `6514/tcp (syslog-tls), 5985/tcp (WEF)` | Central telemetry collection to preserve forensic records across boundary transitions. | T-12 |
| `FW-DMZ-DENY-CORP` | **DENY** | dmz-web01 (10.10.10.10) -> corp-wks01 (10.20.20.0/24) | `any (tested: 445, 3389, 5985/tcp)` | Prevent DMZ foothold lateral movement into Corporate workstation subnet. | T-01 |
| `FW-DMZ-DENY-T0` | **DENY** | dmz-web01 (10.10.10.10) -> ca01, dc01 (10.30.30.0/24) | `any (tested: 135, 389, 445/tcp)` | Prevent direct DMZ access to Domain Controller or Enterprise CA. | T-02, T-03 |
| `FW-CORP-DENY-T0-ADMIN` | **DENY** | corp-wks01 (10.20.20.0/24) -> dc01, ca01 (10.30.30.10, 10.30.30.20) | `22, 3389, 5985, 5986/tcp` | Restrict Tier-0 administrative interfaces exclusively to adm-paw01. | T-04, T-05 |
| `FW-DMZ-DENY-EXT-EGRESS` | **DENY** | dmz-web01 (10.10.10.10) -> ext-client / 0.0.0.0/0 | `any outbound initiation` | Block unapproved outbound C2 / exfiltration egress initiated from DMZ. | T-06 |

## 3. Intended vs. Observed Network Matrix Across Supplied Runs (4 run(s))

| Test ID | Flow | Expected | run-A-baseline (baseline/baseline) | run-B-network-hardened (hardened/baseline) | run-C-identity-hardened (baseline/hardened) | run-D-combined-hardened (hardened/hardened) | Attribution |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `T-01` | `dmz-web01 -> corp-wks01` (`tcp/445,3389,5985`) | `deny` | allow (`FW-DMZ-ALLOW-CORP-OPS`) | deny (`FW-DMZ-DENY-CORP`) | allow (`FW-DMZ-ALLOW-CORP-OPS`) | deny (`FW-DMZ-DENY-CORP`) | FW-DMZ-ALLOW-CORP-OPS -> FW-DMZ-DENY-CORP |
| `T-02` | `dmz-web01 -> ca01` (`tcp/135,445`) | `deny` | allow (`FW-DMZ-ALLOW-T0-LEGACY`) | deny (`FW-DMZ-DENY-T0`) | allow (`FW-DMZ-ALLOW-T0-LEGACY`) | deny (`FW-DMZ-DENY-T0`) | FW-DMZ-ALLOW-T0-LEGACY -> FW-DMZ-DENY-T0 |
| `T-03` | `dmz-web01 -> dc01` (`tcp/389,445`) | `deny` | allow (`FW-DMZ-ALLOW-T0-LEGACY`) | deny (`FW-DMZ-DENY-T0`) | allow (`FW-DMZ-ALLOW-T0-LEGACY`) | deny (`FW-DMZ-DENY-T0`) | FW-DMZ-ALLOW-T0-LEGACY -> FW-DMZ-DENY-T0 |
| `T-04` | `corp-wks01 -> dc01` (`tcp/3389,5985`) | `deny` | allow (`FW-CORP-ALLOW-T0-ADMIN-ANY`) | deny (`FW-CORP-DENY-T0-ADMIN`) | allow (`FW-CORP-ALLOW-T0-ADMIN-ANY`) | deny (`FW-CORP-DENY-T0-ADMIN`) | FW-CORP-ALLOW-T0-ADMIN-ANY -> FW-CORP-DENY-T0-ADMIN |
| `T-05` | `corp-wks01 -> ca01` (`tcp/3389,5985`) | `deny` | allow (`FW-CORP-ALLOW-T0-ADMIN-ANY`) | deny (`FW-CORP-DENY-T0-ADMIN`) | allow (`FW-CORP-ALLOW-T0-ADMIN-ANY`) | deny (`FW-CORP-DENY-T0-ADMIN`) | FW-CORP-ALLOW-T0-ADMIN-ANY -> FW-CORP-DENY-T0-ADMIN |
| `T-06` | `dmz-web01 -> ext-client` (`tcp/443,8443`) | `deny` | allow (`FW-DMZ-ALLOW-EXT-EGRESS`) | deny (`FW-DMZ-DENY-EXT-EGRESS`) | allow (`FW-DMZ-ALLOW-EXT-EGRESS`) | deny (`FW-DMZ-DENY-EXT-EGRESS`) | FW-DMZ-ALLOW-EXT-EGRESS -> FW-DMZ-DENY-EXT-EGRESS |
| `T-07` | `ext-client -> dmz-web01` (`tcp/443`) | `allow` | allow (`FW-EXT-ALLOW-DMZ-WEB`) | allow (`FW-EXT-ALLOW-DMZ-WEB`) | allow (`FW-EXT-ALLOW-DMZ-WEB`) | allow (`FW-EXT-ALLOW-DMZ-WEB`) | HTTP 200 OK from dmz-web01 /healthz |
| `T-08` | `corp-wks01 -> dc01` (`tcp/88,389,445`) | `allow` | allow (`FW-CORP-ALLOW-DC-ADDS`) | allow (`FW-CORP-ALLOW-DC-ADDS`) | allow (`FW-CORP-ALLOW-DC-ADDS`) | allow (`FW-CORP-ALLOW-DC-ADDS`) | Verified AD DS network flow plus DC Kerberos 4768/4769/4624 telemetry |
| `T-09` | `corp-wks01 -> dc01` (`tcp/389,445`) | `allow` | allow (`FW-CORP-ALLOW-DC-ADDS`) | allow (`FW-CORP-ALLOW-DC-ADDS`) | allow (`FW-CORP-ALLOW-DC-ADDS`) | allow (`FW-CORP-ALLOW-DC-ADDS`) | Verified AD DS network flow plus DC Kerberos 4768/4769/4624 telemetry |
| `T-10` | `corp-wks01 -> ca01` (`tcp/135`) | `allow` | allow (`FW-CORP-ALLOW-CA-ENROLL`) | allow (`FW-CORP-ALLOW-CA-ENROLL`) | allow (`FW-CORP-ALLOW-CA-ENROLL`) | allow (`FW-CORP-ALLOW-CA-ENROLL`) | Authorized user CORP\enroll-valid issued Vantage-UserAuth certificate |
| `T-11` | `adm-paw01 -> dc01` (`tcp/5986,3389`) | `allow` | allow (`FW-PAW-ALLOW-T0-ADMIN`) | allow (`FW-PAW-ALLOW-T0-ADMIN`) | allow (`FW-PAW-ALLOW-T0-ADMIN`) | allow (`FW-PAW-ALLOW-T0-ADMIN`) | Designated Tier-0 administration from adm-paw01 verified |
| `T-12` | `fw01 -> log01` (`tcp/6514`) | `allow` | allow (`FW-ALLOW-LOG-FORWARD`) | allow (`FW-ALLOW-LOG-FORWARD`) | allow (`FW-ALLOW-LOG-FORWARD`) | allow (`FW-ALLOW-LOG-FORWARD`) | Central telemetry stream verified to log01:6514 |

## 4. Representative Packet Path Traces
See visual diagram: [routing-packet-trace.svg](./routing-packet-trace.svg) and [architecture-zones-and-tiers.svg](./architecture-zones-and-tiers.svg).

- **`TRACE-EXT-WEB` (ext-client -> dmz-web01 (HTTPS 443)):** `198.51.100.20 -> 10.10.10.10:443` | Observed interfaces: `eth0-ext -> eth1-dmz` | Verdict: **FORWARDED** (`FW-EXT-ALLOW-DMZ-WEB`)
- **`TRACE-DMZ-CORP` (dmz-web01 -> corp-wks01 (SMB 445)):** `10.10.10.10 -> 10.20.20.20:445` | Observed interfaces: `eth1-dmz` | Verdict: **DROPPED_AT_INGRESS_BOUNDARY** (`FW-DMZ-DENY-CORP`)
- **`TRACE-DMZ-CA` (dmz-web01 -> ca01 (RPC 135)):** `10.10.10.10 -> 10.30.30.20:135` | Observed interfaces: `eth1-dmz` | Verdict: **DROPPED_AT_INGRESS_BOUNDARY** (`FW-DMZ-DENY-T0`)
- **`TRACE-CORP-CA` (corp-wks01 -> ca01 (RPC 135 Authorized Enroll)):** `10.20.20.20 -> 10.30.30.20:135` | Observed interfaces: `eth2-corp -> eth3-tier0` | Verdict: **FORWARDED** (`FW-CORP-ALLOW-CA-ENROLL`)
