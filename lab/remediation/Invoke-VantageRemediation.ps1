<#
.SYNOPSIS
    Applies or rolls back VANTAGE identity remediation (AD CS template + OU=Tier0 ACL + Tier-0 GPO).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("Baseline", "Hardened", "Rollback")]
    [string]$Mode,
    [string]$BackupDir = "C:\Vantage\Backups"
)

$ErrorActionPreference = "Stop"
$AdTier0Dir = Join-Path (Split-Path -Parent $PSScriptRoot) "ad-tier0"

if ($Mode -eq "Rollback") {
    $AclBackup = Join-Path $BackupDir "OU-Tier0-acl-backup.clixml"
    if (-not (Test-Path $AclBackup)) {
        throw "Backup file not found: $AclBackup"
    }
    Import-Module ActiveDirectory
    $DomainDN = (Get-ADDomain).DistinguishedName
    $SavedAcl = Import-Clixml -Path $AclBackup
    Set-Acl -Path "AD:\OU=Tier0,$DomainDN" -AclObject $SavedAcl
    & (Join-Path $AdTier0Dir "02-Deploy-ADCS-And-Templates.ps1") -Mode Baseline
    Write-Host "[Rollback] Restored OU=Tier0 ACL from $AclBackup and reverted AD CS template to Baseline."
    return
}

& (Join-Path $AdTier0Dir "02-Deploy-ADCS-And-Templates.ps1") -Mode $Mode
& (Join-Path $AdTier0Dir "03-Configure-Secondary-ACL-And-GPO.ps1") -Mode $Mode -BackupDir $BackupDir
Write-Host "[Remediation] Completed identity posture switch to: $Mode"
