<#
.SYNOPSIS
    Summarizes WSUS compliance by computer target group.

.DESCRIPTION
    Connects to a WSUS server and reports, per target group: total computers,
    computers needing updates, computers with failed updates, and computers
    pending reboot. Read-only; makes no changes to WSUS.

    Lab-safe sample written for public sharing. Test in a lab before
    production use.

.PARAMETER WsusServer
    WSUS server name. Defaults to the local computer.

.PARAMETER Port
    WSUS port. Defaults to 8530 (8531 for SSL).

.PARAMETER UseSsl
    Connect over SSL.

.PARAMETER ExportCsv
    Optional path to also write results as CSV.

.EXAMPLE
    .\Get-WSUSComplianceReport.ps1 -WsusServer WSUS01 -ExportCsv .\compliance.csv

.NOTES
    Author: Perry Buckner (github.com/perry-buckner)
    Requires the UpdateServices PowerShell module (WSUS console / RSAT).
#>
[CmdletBinding()]
param(
    [string]$WsusServer = $env:COMPUTERNAME,
    [int]$Port = 8530,
    [switch]$UseSsl,
    [string]$ExportCsv
)

Import-Module UpdateServices -ErrorAction Stop

$wsus = Get-WsusServer -Name $WsusServer -PortNumber $Port -UseSsl:$UseSsl
$groups = Get-WsusComputerTargetGroup -UpdateServer $wsus

$results = foreach ($group in $groups) {
    $computers = $group.GetComputerTargets()
    $needed = 0; $failed = 0; $pendingReboot = 0

    foreach ($computer in $computers) {
        $summary = $computer.GetUpdateInstallationSummary()
        if ($summary.NotInstalledCount -gt 0) { $needed++ }
        if ($summary.FailedCount -gt 0)       { $failed++ }
        if ($summary.InstalledPendingRebootCount -gt 0) { $pendingReboot++ }
    }

    [PSCustomObject]@{
        TargetGroup     = $group.Name
        TotalComputers  = @($computers).Count
        NeedingUpdates  = $needed
        WithFailures    = $failed
        PendingReboot   = $pendingReboot
        CompliancePct   = if (@($computers).Count) {
            [math]::Round(100 * (1 - $needed / @($computers).Count), 1)
        } else { 100 }
    }
}

$results | Sort-Object CompliancePct | Format-Table -AutoSize

if ($ExportCsv) {
    $results | Export-Csv -Path $ExportCsv -NoTypeInformation
    Write-Information "Wrote $ExportCsv" -InformationAction Continue
}
