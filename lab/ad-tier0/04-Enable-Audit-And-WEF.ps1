<#
.SYNOPSIS
    Enables DC & AD CS Advanced Auditing, verifies NTP time sync, and optionally configures WEF.
.NOTES
    Run on dc01 and ca01. Aligns with Microsoft Events to Monitor (4624, 4768, 4769, 4771, 4662, 5136)
    and AD CS Auditing (4886, 4887, 4898).
#>
[CmdletBinding()]
param(
    [ValidateSet("DC", "CA")]
    [string]$Role = "DC",
    [switch]$VerifyTimeSyncOnly
)

$ErrorActionPreference = "Stop"

Write-Host "[Audit] Checking W32Time status..."
w32tm /query /status

if ($VerifyTimeSyncOnly) {
    return
}

# Enable granular Kerberos, Logon, and Directory Service auditing
$Categories = @(
    "Credential Validation",
    "Kerberos Authentication Service",
    "Kerberos Service Ticket Operations",
    "Logon",
    "Directory Service Access",
    "Directory Service Changes",
    "Certification Services"
)

foreach ($cat in $Categories) {
    auditpol /set /subcategory:"$cat" /success:enable /failure:enable | Out-Null
    Write-Host "[Audit Enabled] $cat (Success + Failure)"
}

if ($Role -eq "CA") {
    # Enable all CA audit events (AuditFilter = 127)
    certutil -setreg CA\AuditFilter 127
    Restart-Service certsvc
    Write-Host "[ca01] CA AuditFilter set to 127 (4886/4887/4898 enabled) and certsvc restarted."
}

Write-Host "[WEF Note] To forward logs to a Windows Collector, run 'winrm qc' and 'wecutil qc', then bind the VANTAGE Event Subscription."
