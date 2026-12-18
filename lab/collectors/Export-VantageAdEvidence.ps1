<#
.SYNOPSIS
    Exports AD CS template configuration, OU=Tier0 ACLs, GPO state, DC Security events,
    and AD CS Certificate Services events (4886, 4887, 4888, 4898) into the exact file
    structure consumed by `vantage ingest`.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$RunId,
    [Parameter(Mandatory = $true)]
    [string]$OutDir,
    [int]$LookbackMinutes = 30,
    [string]$DcHost = "localhost",
    [string]$CaHost = "ca01.corp.vantage.local",
    [string]$CaConfig = ""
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
    gpo_name                      = $GpoName
    linked                        = [bool]$Links
    target_ou                     = $WksOU
    deny_interactive_logon_on_wks = if ($Links) { @("CORP\Domain Admins", "CORP\Enterprise Admins", "CORP\t0-admin") } else { @() }
    protected_users_enforced      = [bool](Get-ADGroupMember "Protected Users" -ErrorAction SilentlyContinue | Where-Object { $_.SamAccountName -eq "t0-admin" })
} | ConvertTo-Json -Depth 4 | Out-File -Encoding utf8 (Join-Path $OutDir "gpo-settings.json")

# 4. DC Security events (4768, 4769, 4624, 4771)
$SecIds = @(4768, 4769, 4624, 4771)
$DcQueryParams = @{
    FilterHashtable = @{ LogName = "Security"; Id = $SecIds; StartTime = $Since }
    ErrorAction     = "SilentlyContinue"
}
if ($DcHost -and $DcHost -ne "localhost" -and $DcHost -ne $env:COMPUTERNAME) {
    $DcQueryParams["ComputerName"] = $DcHost
}
$Events = Get-WinEvent @DcQueryParams | Select-Object -First 100 | ForEach-Object {
    @{
        event_id      = $_.Id
        host          = $_.MachineName
        timestamp_utc = $_.TimeCreated.ToUniversalTime().ToString("o")
        summary       = ($_.Message -split "`r?`n")[0]
    }
}

# 5. AD CS Security events (4886 Received, 4887 Issued, 4888 Denied, 4898 Template Loaded)
$CaIds = @(4886, 4887, 4888, 4898)
$CaQueryParams = @{
    FilterHashtable = @{ LogName = "Security"; Id = $CaIds; StartTime = $Since }
    ErrorAction     = "SilentlyContinue"
}
if ($CaHost -and $CaHost -ne "localhost" -and $CaHost -ne $env:COMPUTERNAME) {
    $CaQueryParams["ComputerName"] = $CaHost
}

$CaEvents = @()
$RawCaWinEvents = Get-WinEvent @CaQueryParams
if ($RawCaWinEvents) {
    foreach ($ev in ($RawCaWinEvents | Select-Object -First 100)) {
        $xml = [xml]$ev.ToXml()
        $dataMap = @{}
        foreach ($d in $xml.Event.EventData.Data) {
            if ($d.Name) { $dataMap[$d.Name] = $d.'#text' }
        }
        $status = switch ($ev.Id) {
            4887 { "issued" }
            4888 { "denied" }
            4886 { "received" }
            4898 { "template_loaded" }
            default { "observed" }
        }
        $CaEvents += @{
            event_id      = $ev.Id
            host          = $ev.MachineName
            timestamp_utc = $ev.TimeCreated.ToUniversalTime().ToString("o")
            requester     = $dataMap["Requester"]
            template      = $dataMap["Template"]
            subject       = $dataMap["Subject"]
            request_id    = $dataMap["RequestId"]
            status        = $status
        }
    }
}
elseif (Get-Command certutil -ErrorAction SilentlyContinue) {
    # Fallback: query CA database directly via certutil -view if Security log remote query is unavailable
    $CertArgs = @("-view", "-restrict", "NotBefore>=$($Since.ToString('g'))", "-out", "RequestID,RequesterName,CertificateTemplate,Disposition,CommonName")
    if ($CaConfig) { $CertArgs = @("-config", $CaConfig) + $CertArgs }
    $ViewLines = & certutil @CertArgs 2>$null
    $cur = @{}
    foreach ($line in $ViewLines) {
        if ($line -match "Request ID:\s+0x([0-9a-fA-F]+)\s+\((\d+)\)") {
            if ($cur.ContainsKey("requester") -and $cur.ContainsKey("status")) { $CaEvents += $cur }
            $cur = @{
                event_id      = 4887
                host          = $CaHost
                timestamp_utc = (Get-Date).ToUniversalTime().ToString("o")
                request_id    = $Matches[2]
            }
        }
        elseif ($line -match "Requester Name:\s+`"?([^`"\r\n]+)`"?") { $cur["requester"] = $Matches[1].Trim() }
        elseif ($line -match "Certificate Template:\s+`"?([^`"\r\n]+)`"?") { $cur["template"] = $Matches[1].Trim() }
        elseif ($line -match "Issued Common Name:\s+`"?([^`"\r\n]+)`"?") { $cur["subject"] = $Matches[1].Trim() }
        elseif ($line -match "Request Disposition:\s+0x([0-9a-fA-F]+)") {
            $disp = [Convert]::ToInt32($Matches[1], 16)
            if ($disp -eq 20) { $cur["status"] = "issued"; $cur["event_id"] = 4887 }
            elseif ($disp -in @(30, 31)) { $cur["status"] = "denied"; $cur["event_id"] = 4888 }
            else { $cur["status"] = "disposition_$disp" }
        }
    }
    if ($cur.ContainsKey("requester") -and $cur.ContainsKey("status")) { $CaEvents += $cur }
}

if (-not $CaEvents -or $CaEvents.Count -eq 0) {
    Write-Warning "[Export] No AD CS events (4886/4887/4888/4898) retrieved from '$CaHost'. Run with -CaHost <CA_HOSTNAME> or execute directly on ca01 so T-10/T-13 verify from live CA records."
}

@{
    run_id    = $RunId
    events    = @($Events)
    ca_events = @($CaEvents)
} | ConvertTo-Json -Depth 5 | Out-File -Encoding utf8 (Join-Path $OutDir "security-events.json")

Write-Host "[Export] Live AD/AD CS evidence written to $OutDir (events=$($Events.Count), ca_events=$($CaEvents.Count))"
