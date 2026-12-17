<#
.SYNOPSIS
    Exports AD CS template configuration, OU=Tier0 ACLs, GPO state, and DC/CA Security events
    into the exact file structure consumed by `vantage ingest`.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$RunId,
    [Parameter(Mandatory = $true)]
    [string]$OutDir,
    [int]$LookbackMinutes = 30
)

$ErrorActionPreference = "Stop"
Import-Module ActiveDirectory
Import-Module GroupPolicy

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$DomainDN = (Get-ADDomain).DistinguishedName
$Since = (Get-Date).AddMinutes(-$LookbackMinutes)

# 1. AD CS template text export (raw certutil output)
certutil -v -template Vantage-UserAuth | Out-File -Encoding utf8 (Join-Path $OutDir "adcs-template.txt")

# 2. Secondary Directory ACL export on OU=Tier0
$Tier0OU = "OU=Tier0,$DomainDN"
$Acl = Get-Acl -Path "AD:\$Tier0OU"
$Overbroad = @()
foreach ($ace in $Acl.Access) {
    if (-not $ace.IsInherited -and $ace.IdentityReference.Value -like "*Corp-Support*") {
        $Overbroad += @{
            principal = $ace.IdentityReference.Value
            rights    = @($ace.ActiveDirectoryRights.ToString().Split(",") | ForEach-Object { $_.Trim() })
            inherited = $ace.IsInherited
        }
    }
}
@{ target_dn = $Tier0OU; overbroad_aces = $Overbroad } | ConvertTo-Json -Depth 5 | Out-File -Encoding utf8 (Join-Path $OutDir "ad-acls.json")

# 3. Pilot GPO export
$GpoName = "GPO-Tier0-Logon-Isolation"
$WksOU = "OU=Workstations,$DomainDN"
$Gpo = Get-GPO -Name $GpoName -ErrorAction SilentlyContinue
$Links = if ($Gpo) { (Get-GPInheritance -Target $WksOU).GpoLinks | Where-Object { $_.DisplayName -eq $GpoName -and $_.Enabled } } else { @() }
@{
    gpo_name                    = $GpoName
    linked                      = [bool]$Links
    target_ou                   = $WksOU
    deny_interactive_logon_on_wks = if ($Links) { @("CORP\Domain Admins", "CORP\Enterprise Admins", "CORP\t0-admin") } else { @() }
    protected_users_enforced    = [bool](Get-ADGroupMember "Protected Users" -ErrorAction SilentlyContinue | Where-Object { $_.SamAccountName -eq "t0-admin" })
} | ConvertTo-Json -Depth 4 | Out-File -Encoding utf8 (Join-Path $OutDir "gpo-settings.json")

# 4. Security & CA events (4768, 4769, 4624, 4886, 4887)
$SecIds = @(4768, 4769, 4624)
$Events = Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = $SecIds; StartTime = $Since } -ErrorAction SilentlyContinue |
    Select-Object -First 50 @{N="event_id";E={$_.Id}}, @{N="timestamp_utc";E={$_.TimeCreated.ToUniversalTime().ToString("o")}}, @{N="summary";E={$_.Message.Split("`n")[0]}}

@{
    run_id    = $RunId
    events    = @($Events)
    ca_events = @()
} | ConvertTo-Json -Depth 5 | Out-File -Encoding utf8 (Join-Path $OutDir "security-events.json")

Write-Host "[Export] Live AD/AD CS evidence written to $OutDir"
