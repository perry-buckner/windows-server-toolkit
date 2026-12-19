<#
.SYNOPSIS
    Finds stale enabled Active Directory user and computer accounts.

.DESCRIPTION
    Reports enabled accounts whose last logon (LastLogonDate, replicated
    from lastLogonTimestamp) is older than a threshold, plus accounts that
    have never logged on. REPORT ONLY: this script never disables, moves,
    or deletes anything. Review the list with account owners before acting.

    Lab-safe sample written for public sharing. Test in a lab before
    production use.

.PARAMETER DaysInactive
    Days without a logon before an account is flagged. Default 90.

.PARAMETER SearchBase
    Optional distinguished name to limit the search, e.g.
    "OU=Servers,DC=example,DC=com". Defaults to the whole domain.

.PARAMETER ExportCsv
    Optional path to also write results as CSV.

.EXAMPLE
    .\Find-StaleADAccounts.ps1 -DaysInactive 90 -ExportCsv .\stale.csv

.NOTES
    Author: Perry Buckner (github.com/perry-buckner)
    Requires the ActiveDirectory module (RSAT). LastLogonDate can lag real
    logons by up to ~14 days due to replication; allow margin.
#>
[CmdletBinding()]
param(
    [int]$DaysInactive = 90,
    [string]$SearchBase,
    [string]$ExportCsv
)

Import-Module ActiveDirectory -ErrorAction Stop

$cutoff = (Get-Date).AddDays(-$DaysInactive)
$common = @{ Filter = 'Enabled -eq $true'; Properties = 'LastLogonDate', 'WhenCreated', 'Description' }
if ($SearchBase) { $common.SearchBase = $SearchBase }

$users = Get-ADUser @common | Where-Object {
    -not $_.LastLogonDate -or $_.LastLogonDate -lt $cutoff
} | ForEach-Object {
    [PSCustomObject]@{
        Type        = 'User'
        Name        = $_.SamAccountName
        LastLogon   = $_.LastLogonDate
        Created     = $_.WhenCreated
        Description = $_.Description
        DN          = $_.DistinguishedName
    }
}

$computers = Get-ADComputer @common | Where-Object {
    -not $_.LastLogonDate -or $_.LastLogonDate -lt $cutoff
} | ForEach-Object {
    [PSCustomObject]@{
        Type        = 'Computer'
        Name        = $_.Name
        LastLogon   = $_.LastLogonDate
        Created     = $_.WhenCreated
        Description = $_.Description
        DN          = $_.DistinguishedName
    }
}

$results = @($users) + @($computers) | Sort-Object Type, LastLogon
$results | Format-Table Type, Name, LastLogon, Created -AutoSize
Write-Information "$($results.Count) stale enabled account(s) at $DaysInactive+ days. Report only - nothing was changed." -InformationAction Continue

if ($ExportCsv) {
    $results | Export-Csv -Path $ExportCsv -NoTypeInformation
    Write-Information "Wrote $ExportCsv" -InformationAction Continue
}
