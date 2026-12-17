<#
.SYNOPSIS
    Creates isolated Private Hyper-V virtual switches for the VANTAGE five-segment lab.
.DESCRIPTION
    Creates Private (host-isolated, zero external internet exposure) virtual switches:
    Vantage-EXT, Vantage-DMZ, Vantage-CORP, Vantage-TIER0, Vantage-MGMT.
    Supports -WhatIf for safe dry-run review prior to host modification.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidateSet("Private", "Internal")]
    [string]$SwitchType = "Private"
)

$ErrorActionPreference = "Stop"

$Switches = @(
    @{ Name = "Vantage-EXT";   Notes = "External test segment (198.51.100.0/24)" },
    @{ Name = "Vantage-DMZ";   Notes = "Zone 1 Perimeter DMZ (10.10.10.0/24)" },
    @{ Name = "Vantage-CORP";  Notes = "Zone 2 Corporate (10.20.20.0/24)" },
    @{ Name = "Vantage-TIER0"; Notes = "Zone 3 Tier-0 DC01 & CA01 (10.30.30.0/24)" },
    @{ Name = "Vantage-MGMT";  Notes = "Shared Infra PAW & Log Collector (10.99.0.0/24)" }
)

if (-not (Get-Command Get-VMSwitch -ErrorAction SilentlyContinue)) {
    throw "Hyper-V PowerShell module not found. Enable Hyper-V Management Tools first."
}

foreach ($sw in $Switches) {
    $existing = Get-VMSwitch -Name $sw.Name -ErrorAction SilentlyContinue
    if ($existing) {
        Write-Host "[SKIP] Switch already exists: $($sw.Name) ($($existing.SwitchType))"
        continue
    }
    if ($PSCmdlet.ShouldProcess($sw.Name, "New-VMSwitch -SwitchType $SwitchType")) {
        New-VMSwitch -Name $sw.Name -SwitchType $SwitchType -Notes $sw.Notes | Out-Null
        Write-Host "[CREATED] $($sw.Name) ($SwitchType)"
    }
}
