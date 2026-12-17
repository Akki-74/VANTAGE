# VANTAGE — Evidence Index

| Run ID | Evidence Ref | Source Type | File Path | Provenance | Summary |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `run-A-baseline` | `EV-FW-LOG` | `firewall_log` | `evidence/fw-flows.log` | `synthetic_fixture` | nftables forwarding & boundary logs on fw01 showing interface ingress/egress and rule IDs. |
| `run-A-baseline` | `EV-PROBE-NET` | `probe_output` | `evidence/probes.json` | `synthetic_fixture` | Benign TCP/HTTPS connectivity test outcomes across external, DMZ, Corporate, and Tier-0. |
| `run-A-baseline` | `EV-PCAP-TRACE` | `pcap_trace` | `evidence/pcap-summary.json` | `synthetic_fixture` | Multi-interface packet capture summary tracing packet hops across eth0-ext, eth1-dmz, eth2-corp, eth3-tier0. |
| `run-A-baseline` | `EV-ADCS-CFG` | `adcs_config` | `evidence/adcs-template.txt` | `synthetic_fixture` | AD CS template export: EnrolleeSuppliesSubject=True, Principals=['CORP\\Domain Users']. |
| `run-A-baseline` | `EV-AD-ACL` | `ad_acl_export` | `evidence/ad-acls.json` | `synthetic_fixture` | Directory ACL snapshot: 1 overbroad ACE(s) present. |
| `run-A-baseline` | `EV-GPO-CFG` | `gpo_export` | `evidence/gpo-settings.json` | `synthetic_fixture` | GPO export: linked=False, deny_interactive=[]. |
| `run-A-baseline` | `EV-DC-SEC` | `dc_security_event` | `evidence/security-events.json` | `synthetic_fixture` | DC Security audit events (4768, 4769, 4624) verifying Kerberos ticket workflow and sign-in telemetry. |
| `run-A-baseline` | `EV-CA-EVENTS` | `dc_security_event` | `evidence/security-events.json` | `synthetic_fixture` | CA certificate request & issuance records for authorized (enroll-valid) vs out-of-scope (j.miller) requests. |
| `run-A-baseline` | `EV-ASSUMP-DMZ-CORP` | `modeling_assumption` | `docs/architecture.md` | `explicit_assumption` | Assumed foothold-to-Corporate identity pivot whenever DMZ has lateral reachability to corp-wks01. |
| `run-B-network-hardened` | `EV-FW-LOG` | `firewall_log` | `evidence/fw-flows.log` | `synthetic_fixture` | nftables forwarding & boundary logs on fw01 showing interface ingress/egress and rule IDs. |
| `run-B-network-hardened` | `EV-PROBE-NET` | `probe_output` | `evidence/probes.json` | `synthetic_fixture` | Benign TCP/HTTPS connectivity test outcomes across external, DMZ, Corporate, and Tier-0. |
| `run-B-network-hardened` | `EV-PCAP-TRACE` | `pcap_trace` | `evidence/pcap-summary.json` | `synthetic_fixture` | Multi-interface packet capture summary tracing packet hops across eth0-ext, eth1-dmz, eth2-corp, eth3-tier0. |
| `run-B-network-hardened` | `EV-ADCS-CFG` | `adcs_config` | `evidence/adcs-template.txt` | `synthetic_fixture` | AD CS template export: EnrolleeSuppliesSubject=True, Principals=['CORP\\Domain Users']. |
| `run-B-network-hardened` | `EV-AD-ACL` | `ad_acl_export` | `evidence/ad-acls.json` | `synthetic_fixture` | Directory ACL snapshot: 1 overbroad ACE(s) present. |
| `run-B-network-hardened` | `EV-GPO-CFG` | `gpo_export` | `evidence/gpo-settings.json` | `synthetic_fixture` | GPO export: linked=False, deny_interactive=[]. |
| `run-B-network-hardened` | `EV-DC-SEC` | `dc_security_event` | `evidence/security-events.json` | `synthetic_fixture` | DC Security audit events (4768, 4769, 4624) verifying Kerberos ticket workflow and sign-in telemetry. |
| `run-B-network-hardened` | `EV-CA-EVENTS` | `dc_security_event` | `evidence/security-events.json` | `synthetic_fixture` | CA certificate request & issuance records for authorized (enroll-valid) vs out-of-scope (j.miller) requests. |
| `run-B-network-hardened` | `EV-ASSUMP-DMZ-CORP` | `modeling_assumption` | `docs/architecture.md` | `explicit_assumption` | Assumed foothold-to-Corporate identity pivot whenever DMZ has lateral reachability to corp-wks01. |
| `run-C-identity-hardened` | `EV-FW-LOG` | `firewall_log` | `evidence/fw-flows.log` | `synthetic_fixture` | nftables forwarding & boundary logs on fw01 showing interface ingress/egress and rule IDs. |
| `run-C-identity-hardened` | `EV-PROBE-NET` | `probe_output` | `evidence/probes.json` | `synthetic_fixture` | Benign TCP/HTTPS connectivity test outcomes across external, DMZ, Corporate, and Tier-0. |
| `run-C-identity-hardened` | `EV-PCAP-TRACE` | `pcap_trace` | `evidence/pcap-summary.json` | `synthetic_fixture` | Multi-interface packet capture summary tracing packet hops across eth0-ext, eth1-dmz, eth2-corp, eth3-tier0. |
| `run-C-identity-hardened` | `EV-ADCS-CFG` | `adcs_config` | `evidence/adcs-template.txt` | `synthetic_fixture` | AD CS template export: EnrolleeSuppliesSubject=False, Principals=['CORP\\Enroll-AuthorizedUsers']. |
| `run-C-identity-hardened` | `EV-AD-ACL` | `ad_acl_export` | `evidence/ad-acls.json` | `synthetic_fixture` | Directory ACL snapshot: 0 overbroad ACE(s) present. |
| `run-C-identity-hardened` | `EV-GPO-CFG` | `gpo_export` | `evidence/gpo-settings.json` | `synthetic_fixture` | GPO export: linked=True, deny_interactive=['CORP\\Domain Admins', 'CORP\\Enterprise Admins', 'CORP\\t0-admin']. |
| `run-C-identity-hardened` | `EV-DC-SEC` | `dc_security_event` | `evidence/security-events.json` | `synthetic_fixture` | DC Security audit events (4768, 4769, 4624) verifying Kerberos ticket workflow and sign-in telemetry. |
| `run-C-identity-hardened` | `EV-CA-EVENTS` | `dc_security_event` | `evidence/security-events.json` | `synthetic_fixture` | CA certificate request & issuance records for authorized (enroll-valid) vs out-of-scope (j.miller) requests. |
| `run-C-identity-hardened` | `EV-ASSUMP-DMZ-CORP` | `modeling_assumption` | `docs/architecture.md` | `explicit_assumption` | Assumed foothold-to-Corporate identity pivot whenever DMZ has lateral reachability to corp-wks01. |
| `run-D-combined-hardened` | `EV-FW-LOG` | `firewall_log` | `evidence/fw-flows.log` | `synthetic_fixture` | nftables forwarding & boundary logs on fw01 showing interface ingress/egress and rule IDs. |
| `run-D-combined-hardened` | `EV-PROBE-NET` | `probe_output` | `evidence/probes.json` | `synthetic_fixture` | Benign TCP/HTTPS connectivity test outcomes across external, DMZ, Corporate, and Tier-0. |
| `run-D-combined-hardened` | `EV-PCAP-TRACE` | `pcap_trace` | `evidence/pcap-summary.json` | `synthetic_fixture` | Multi-interface packet capture summary tracing packet hops across eth0-ext, eth1-dmz, eth2-corp, eth3-tier0. |
| `run-D-combined-hardened` | `EV-ADCS-CFG` | `adcs_config` | `evidence/adcs-template.txt` | `synthetic_fixture` | AD CS template export: EnrolleeSuppliesSubject=False, Principals=['CORP\\Enroll-AuthorizedUsers']. |
| `run-D-combined-hardened` | `EV-AD-ACL` | `ad_acl_export` | `evidence/ad-acls.json` | `synthetic_fixture` | Directory ACL snapshot: 0 overbroad ACE(s) present. |
| `run-D-combined-hardened` | `EV-GPO-CFG` | `gpo_export` | `evidence/gpo-settings.json` | `synthetic_fixture` | GPO export: linked=True, deny_interactive=['CORP\\Domain Admins', 'CORP\\Enterprise Admins', 'CORP\\t0-admin']. |
| `run-D-combined-hardened` | `EV-DC-SEC` | `dc_security_event` | `evidence/security-events.json` | `synthetic_fixture` | DC Security audit events (4768, 4769, 4624) verifying Kerberos ticket workflow and sign-in telemetry. |
| `run-D-combined-hardened` | `EV-CA-EVENTS` | `dc_security_event` | `evidence/security-events.json` | `synthetic_fixture` | CA certificate request & issuance records for authorized (enroll-valid) vs out-of-scope (j.miller) requests. |
| `run-D-combined-hardened` | `EV-ASSUMP-DMZ-CORP` | `modeling_assumption` | `docs/architecture.md` | `explicit_assumption` | Assumed foothold-to-Corporate identity pivot whenever DMZ has lateral reachability to corp-wks01. |
