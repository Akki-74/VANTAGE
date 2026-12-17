<#
.SYNOPSIS
    Installs Enterprise Root CA on ca01 (separate from dc01) and configures template Vantage-UserAuth
    in either Baseline (ESC1-exposed) or Hardened (remediated) posture.
.NOTES
    Run on domain-joined ca01 (10.30.30.20/24) as Enterprise Admin (from adm-paw01 / local console).
    Keep IIS Certificate Web Enrollment uninstalled in v1 per scope guidance.
#>
[CmdletBinding()]
param(
    [ValidateSet("InstallCA", "Baseline", "Hardened")]
    [string]$Mode = "Baseline",
    [string]$TemplateName = "Vantage-UserAuth",
    [string]$CaCommonName = "VANTAGE-CORP-CA"
)

$ErrorActionPreference = "Stop"
Import-Module ActiveDirectory

if ($Mode -eq "InstallCA") {
    Install-WindowsFeature -Name ADCS-Cert-Authority -IncludeManagementTools
    Install-AdcsCertificationAuthority `
        -CAType EnterpriseRootCA `
        -CACommonName $CaCommonName `
        -KeyLength 2048 `
        -HashAlgorithmName SHA256 `
        -CryptoProviderName "RSA#Microsoft Software Key Storage Provider" `
        -ValidityPeriod Years `
        -ValidityPeriodUnits 5 `
        -Force
    Write-Host "[ca01] Enterprise Root CA '$CaCommonName' installed. Next: duplicate User template as '$TemplateName' in certtmpl.msc and run with -Mode Baseline."
    return
}

$ConfigNC = (Get-ADRootDSE).configurationNamingContext
$TemplateDN = "CN=$TemplateName,CN=Certificate Templates,CN=Public Key Services,CN=Services,$ConfigNC"
$TemplateObj = Get-ADObject -Identity $TemplateDN -Properties "msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag", "pKIExtendedKeyUsage"

$DomainSID = (Get-ADDomain).DomainSID.Value
$EnrollGuid = [Guid]"0e10c968-78fb-11d2-90d4-00c04f79dc55"

$ACL = Get-Acl -Path "AD:\$TemplateDN"
# Clean existing non-admin Enroll ACEs for Domain Users / Enroll-AuthorizedUsers
$TargetAccounts = @("CORP\Domain Users", "CORP\Enroll-AuthorizedUsers")
foreach ($acct in $TargetAccounts) {
    $sid = (New-Object System.Security.Principal.NTAccount($acct)).Translate([System.Security.Principal.SecurityIdentifier])
    $ACL.Access | Where-Object { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $sid -and $_.ObjectType -eq $EnrollGuid } | ForEach-Object {
        $ACL.RemoveAccessRule($_) | Out-Null
    }
}

if ($Mode -eq "Baseline") {
    # CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT = 0x1
    Set-ADObject -Identity $TemplateDN -Replace @{
        "msPKI-Certificate-Name-Flag" = 1
        "msPKI-Enrollment-Flag"       = 0
    }
    $sid = (New-Object System.Security.Principal.NTAccount("CORP\Domain Users")).Translate([System.Security.Principal.SecurityIdentifier])
    $ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
        $sid,
        [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight,
        [System.Security.AccessControl.AccessControlType]::Allow,
        $EnrollGuid
    )
    $ACL.AddAccessRule($ace)
    Set-Acl -Path "AD:\$TemplateDN" -AclObject $ACL
    Write-Host "[ca01] Applied BASELINE AD CS posture to '$TemplateName' (EnrolleeSuppliesSubject=true, Enroll=Domain Users)."
}
else {
    # Hardened: CT_FLAG_SUBJECT_REQUIRE_DIRECTORY_PATH = 0x80000000 (-2147483648 signed int32) + Subject alt UPN
    # Plus CT_FLAG_AUTO_ENROLLMENT (0x20)
    $DirSubjectFlag = -2147483648 -bor 0x20000000
    Set-ADObject -Identity $TemplateDN -Replace @{
        "msPKI-Certificate-Name-Flag" = $DirSubjectFlag
        "msPKI-Enrollment-Flag"       = 32
    }
    $sid = (New-Object System.Security.Principal.NTAccount("CORP\Enroll-AuthorizedUsers")).Translate([System.Security.Principal.SecurityIdentifier])
    $ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
        $sid,
        [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight,
        [System.Security.AccessControl.AccessControlType]::Allow,
        $EnrollGuid
    )
    $ACL.AddAccessRule($ace)
    Set-Acl -Path "AD:\$TemplateDN" -AclObject $ACL
    Write-Host "[ca01] Applied HARDENED AD CS posture to '$TemplateName' (Subject from Directory, Enroll=Enroll-AuthorizedUsers)."
}
