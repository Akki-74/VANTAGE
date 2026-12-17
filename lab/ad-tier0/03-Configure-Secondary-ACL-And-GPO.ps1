<#
.SYNOPSIS
    Configures or remediates the secondary Directory ACL case on OU=Tier0 and links GPO-Tier0-Logon-Isolation.
#>
[CmdletBinding()]
param(
    [ValidateSet("Baseline", "Hardened")]
    [string]$Mode = "Baseline",
    [string]$BackupDir = "C:\Vantage\Backups"
)

$ErrorActionPreference = "Stop"
Import-Module ActiveDirectory
Import-Module GroupPolicy

New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null
$DomainDN = (Get-ADDomain).DistinguishedName
$Tier0OU = "OU=Tier0,$DomainDN"
$WksOU = "OU=Workstations,$DomainDN"
$GpoName = "GPO-Tier0-Logon-Isolation"

# Save ACL backup prior to modifications
$Acl = Get-Acl -Path "AD:\$Tier0OU"
$Acl | Export-Clixml -Path (Join-Path $BackupDir "OU-Tier0-acl-backup.clixml")

$SupportSid = (New-Object System.Security.Principal.NTAccount("CORP\Corp-Support")).Translate([System.Security.Principal.SecurityIdentifier])

if ($Mode -eq "Baseline") {
    $ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
        $SupportSid,
        ([System.DirectoryServices.ActiveDirectoryRights]::WriteDacl -bor [System.DirectoryServices.ActiveDirectoryRights]::GenericWrite),
        [System.Security.AccessControl.AccessControlType]::Allow,
        [System.DirectoryServices.ActiveDirectorySecurityInheritance]::All
    )
    $Acl.AddAccessRule($ace)
    Set-Acl -Path "AD:\$Tier0OU" -AclObject $Acl

    $existingGpo = Get-GPO -Name $GpoName -ErrorAction SilentlyContinue
    if ($existingGpo) {
        Remove-GPLink -Name $GpoName -Target $WksOU -ErrorAction SilentlyContinue
    }
    Write-Host "[dc01] Applied BASELINE ACL/GPO posture (Corp-Support WriteDacl on OU=Tier0; Tier-0 logon GPO unlinked)."
}
else {
    $Acl.Access | Where-Object {
        -not $_.IsInherited -and
        $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $SupportSid
    } | ForEach-Object {
        $Acl.RemoveAccessRule($_) | Out-Null
    }
    Set-Acl -Path "AD:\$Tier0OU" -AclObject $Acl

    if (-not (Get-GPO -Name $GpoName -ErrorAction SilentlyContinue)) {
        New-GPO -Name $GpoName -Comment "Deny Tier-0 interactive and RDP logon on Corporate workstations" | Out-Null
    }
    # Link GPO to OU=Workstations; User Rights Assignment (SeDenyInteractiveLogonRight / SeDenyRemoteInteractiveLogonRight)
    # should be configured via GPMC / SecEdit template for CORP\Domain Admins, CORP\Enterprise Admins, CORP\t0-admin.
    New-GPLink -Name $GpoName -Target $WksOU -LinkEnabled Yes -ErrorAction SilentlyContinue | Out-Null
    Add-ADGroupMember -Identity "Protected Users" -Members "t0-admin" -ErrorAction SilentlyContinue
    Write-Host "[dc01] Applied HARDENED ACL/GPO posture (removed Corp-Support ACE; linked $GpoName; t0-admin in Protected Users)."
}
