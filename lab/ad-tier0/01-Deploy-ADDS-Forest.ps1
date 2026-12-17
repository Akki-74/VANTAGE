<#
.SYNOPSIS
    Deploys the VANTAGE single-forest, single-domain AD DS environment on dc01 (corp.vantage.local)
    and provisions OUs, test identities, and groups.
.NOTES
    Run on dc01 (10.30.30.10/24) as local Administrator. Passwords are supplied interactively or
    via SecureString parameter; no credentials are stored in source control.
#>
[CmdletBinding()]
param(
    [string]$DomainName = "corp.vantage.local",
    [string]$NetbiosName = "CORP",
    [switch]$CreateIdentitiesOnly,
    [Parameter(Mandatory = $false)]
    [SecureString]$SafeModeAdminPassword,
    [Parameter(Mandatory = $false)]
    [SecureString]$StandardTestUserPassword
)

$ErrorActionPreference = "Stop"

if (-not $CreateIdentitiesOnly) {
    Install-WindowsFeature -Name AD-Domain-Services -IncludeManagementTools
    if (-not $SafeModeAdminPassword) {
        $SafeModeAdminPassword = Read-Host -Prompt "Enter Directory Services Restore Mode (DSRM) password" -AsSecureString
    }
    Write-Host "[dc01] Promoting to Forest Root DC for $DomainName ..."
    Install-ADDSForest `
        -DomainName $DomainName `
        -DomainNetbiosName $NetbiosName `
        -SafeModeAdministratorPassword $SafeModeAdminPassword `
        -InstallDns:$true `
        -NoRebootOnCompletion:$false `
        -Force
    return
}

Import-Module ActiveDirectory

if (-not $StandardTestUserPassword) {
    $StandardTestUserPassword = Read-Host -Prompt "Enter password for VANTAGE lab test identities" -AsSecureString
}

$DomainDN = (Get-ADDomain).DistinguishedName
$OUs = @("Tier0", "CorporateUsers", "Workstations", "ServiceAccounts")
foreach ($ou in $OUs) {
    if (-not (Get-ADOrganizationalUnit -Filter "Name -eq '$ou'" -ErrorAction SilentlyContinue)) {
        New-ADOrganizationalUnit -Name $ou -Path $DomainDN -ProtectedFromAccidentalDeletion $true
        Write-Host "[CREATED OU] $ou"
    }
}

$Groups = @("Corp-StandardUsers", "Corp-Support", "Enroll-AuthorizedUsers")
foreach ($grp in $Groups) {
    if (-not (Get-ADGroup -Filter "Name -eq '$grp'" -ErrorAction SilentlyContinue)) {
        New-ADGroup -Name $grp -GroupScope Global -GroupCategory Security -Path "OU=CorporateUsers,$DomainDN"
        Write-Host "[CREATED GROUP] $grp"
    }
}

if (-not (Get-ADGroup -Filter "Name -eq 'Tier0-Ops'" -ErrorAction SilentlyContinue)) {
    New-ADGroup -Name "Tier0-Ops" -GroupScope Global -GroupCategory Security -Path "OU=Tier0,$DomainDN"
    Write-Host "[CREATED GROUP] Tier0-Ops in OU=Tier0"
}

$Users = @(
    @{ Sam = "j.miller";     Name = "Jordan Miller";    OU = "OU=CorporateUsers,$DomainDN"; Group = "Corp-StandardUsers" },
    @{ Sam = "l.ortiz";      Name = "Luis Ortiz";       OU = "OU=CorporateUsers,$DomainDN"; Group = "Corp-Support" },
    @{ Sam = "enroll-valid"; Name = "Authorized Enroll";OU = "OU=CorporateUsers,$DomainDN"; Group = "Enroll-AuthorizedUsers" },
    @{ Sam = "t0-admin";     Name = "Tier0 Admin";      OU = "OU=Tier0,$DomainDN";          Group = "Domain Admins" }
)

foreach ($u in $Users) {
    if (-not (Get-ADUser -Filter "SamAccountName -eq '$($u.Sam)'" -ErrorAction SilentlyContinue)) {
        New-ADUser `
            -SamAccountName $u.Sam `
            -Name $u.Name `
            -UserPrincipalName "$($u.Sam)@$DomainName" `
            -Path $u.OU `
            -AccountPassword $StandardTestUserPassword `
            -Enabled $true `
            -PasswordNeverExpires $false
        Write-Host "[CREATED USER] $($u.Sam)"
    }
    Add-ADGroupMember -Identity $u.Group -Members $u.Sam -ErrorAction SilentlyContinue
}
Write-Host "[dc01] VANTAGE AD DS structure ready. Re-run with -CreateIdentitiesOnly:$false only on initial DCPROMO."
