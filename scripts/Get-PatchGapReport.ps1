<#
.SYNOPSIS
    Lists WSUS clients with patch gaps: stale reporting or missing updates.

.DESCRIPTION
    Reports computers that have not contacted WSUS within a threshold, or
    that still need approved updates, sorted worst-first. This is the list
    you work from before a patch deadline. Read-only.

    Lab-safe sample written for public sharing. Test in a lab before
    production use.

.PARAMETER WsusServer
    WSUS server name. Defaults to the local computer.

.PARAMETER Port
    WSUS port. Defaults to 8530 (8531 for SSL).

.PARAMETER UseSsl
    Connect over SSL.

.PARAMETER DaysSinceReport
    Flag computers whose last WSUS contact is older than this. Default 14.

.PARAMETER ExportCsv
    Optional path to also write results as CSV.

.EXAMPLE
    .\Get-PatchGapReport.ps1 -WsusServer WSUS01 -DaysSinceReport 7

.NOTES
    Author: Perry Buckner (github.com/perry-buckner)
    Requires the UpdateServices PowerShell module (WSUS console / RSAT).
#>
[CmdletBinding()]
param(
    [string]$WsusServer = $env:COMPUTERNAME,
    [int]$Port = 8530,
    [switch]$UseSsl,
    [int]$DaysSinceReport = 14,
    [string]$ExportCsv
)

Import-Module UpdateServices -ErrorAction Stop

$wsus = Get-WsusServer -Name $WsusServer -PortNumber $Port -UseSsl:$UseSsl
$cutoff = (Get-Date).AddDays(-$DaysSinceReport)

$results = foreach ($computer in $wsus.GetComputerTargets()) {
    $summary = $computer.GetUpdateInstallationSummary()
    $stale = $computer.LastReportedStatusTime -lt $cutoff
    $missing = $summary.NotInstalledCount

    if ($stale -or $missing -gt 0) {
        [PSCustomObject]@{
            ComputerName    = $computer.FullDomainName
            OS              = $computer.OSDescription
            LastReported    = $computer.LastReportedStatusTime
            DaysSinceReport = [math]::Round(((Get-Date) - $computer.LastReportedStatusTime).TotalDays, 1)
            UpdatesNeeded   = $missing
            UpdatesFailed   = $summary.FailedCount
            PendingReboot   = $summary.InstalledPendingRebootCount
            Stale           = $stale
        }
    }
}

$results |
    Sort-Object @{ Expression = 'Stale'; Descending = $true },
                @{ Expression = 'UpdatesNeeded'; Descending = $true } |
    Format-Table -AutoSize

if ($ExportCsv) {
    $results | Export-Csv -Path $ExportCsv -NoTypeInformation
    Write-Information "Wrote $ExportCsv" -InformationAction Continue
}
