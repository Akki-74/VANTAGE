# VANTAGE v1 Study — Kerberos Telemetry & AD CS Authentication Events

Per VANTAGE v1 scope, Kerberos is studied as a **telemetry and protocol correlation exercise** rather than an exploitation vector. Capturing a clean baseline during normal workstation activity (`T-17`) explains what Domain Controller Security logs reveal and how anomalous certificate-based logons stand out.

## 1. Normal Sign-In & Service Access Event Sequence (`corp\j.miller` on `corp-wks01`)

When `CORP\j.miller` signs in to `corp-wks01` (`10.20.20.20`) and pulls Group Policy / SYSVOL shares from `dc01` (`10.30.30.10`), `dc01` records three correlated events:

1. **Event `4768` — A Kerberos authentication ticket (TGT) was requested (`AS-REQ`):**
   - **What it tells us:** `j.miller` authenticated to the KDC (`dc01`) to obtain a Ticket Granting Ticket (`krbtgt`).
   - **Key fields:** `TargetUserName = j.miller`, `IpAddress = 10.20.20.20`, `TicketEncryptionType = 0x12` (AES256-CTS-HMAC-SHA1-96), `PreAuthType = 2` (password-derived PA-ENC-TIMESTAMP), `Status = 0x0`.
   - **Why `PreAuthType` matters for AD CS:** When a client authenticates via PKINIT using an AD CS certificate, `4768` records `PreAuthType = 15/16` (PKINIT) alongside `CertIssuerName` (`VANTAGE-CORP-CA`) and `CertSerialNumber`! Comparing `CertThumbprint`/`CertSerialNumber` against `ca01` Event `4887` ties the DC Kerberos TGT directly back to the exact CA issuance record.

2. **Event `4769` — A Kerberos service ticket was requested (`TGS-REQ`):**
   - **What it tells us:** Using the TGT, `corp-wks01` requested a service ticket for `cifs/dc01.corp.vantage.local` (SYSVOL GPO read) or `ldap/dc01.corp.vantage.local`.
   - **Key fields:** `ServiceName = cifs/dc01.corp.vantage.local`, `TicketEncryptionType = 0x12` (confirms healthy AES256, not legacy RC4 `0x17`).

3. **Event `4624` — An account was successfully logged on:**
   - **What it tells us:** `LogonType = 3` (Network logon to `dc01` SYSVOL/IPC$) or `LogonType = 2`/`11` interactively on `corp-wks01`, completing the session correlation chain.

4. **Event `4771` — Kerberos pre-authentication failed (Baseline Noise / Detection):**
   - Monitored with `Failure` auditing enabled so wrong passwords, expired keys, or denied `Protected Users` / logon restriction attempts appear immediately.

## 2. Correlating AD CS Issuance (`4886`, `4887`, `4898`)

- **`4886` (Certificate Services received a certificate request):** Records the requester (`CORP\enroll-valid` vs out-of-scope `CORP\j.miller`) and request ID.
- **`4887` (Certificate Services approved and issued a certificate):** Records the issued `Subject`, `CertificateTemplate = Vantage-UserAuth`, and serial number—enabling one-to-one correlation with `4768` PKINIT logons.
- **`4898` (Certificate Services loaded a template):** Confirms when `Vantage-UserAuth` policy changes take effect on `ca01`.

## 3. References

- Microsoft Appendix L: Events to Monitor — `https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/appendix-l--events-to-monitor`
- Microsoft AD CS Auditing — `https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/secure-delegate-audit-certification-authority`
