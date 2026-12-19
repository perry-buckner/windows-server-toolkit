<#
.SYNOPSIS
    Quick read-only health snapshot for one or more Windows servers.

.DESCRIPTION
    For each target: OS and uptime, free disk space per fixed drive, memory
    use, status of key services, and whether a reboot is pending (Windows
    Update / Component Based Servicing registry flags). Read-only.

    Lab-safe sample written for public sharing. Test in a lab before
    production use.

.PARAMETER ComputerName
    One or more server names. Defaults to the local computer.

.PARAMETER ServiceName
    Services to check. Defaults to a small core set.

.EXAMPLE
    .\Get-ServerHealthCheck.ps1 -ComputerName SERVER01, SERVER02

.EXAMPLE
    'SERVER01','SERVER02' | .\Get-ServerHealthCheck.ps1

.NOTES
    Author: Perry Buckner (github.com/perry-buckner)
    Remote targets need WinRM/CIM access.
#>
[CmdletBinding()]
param(
    [Parameter(ValueFromPipeline)]
    [string[]]$ComputerName = $env:COMPUTERNAME,
    [string[]]$ServiceName = @('LanmanServer', 'WinRM', 'W32Time', 'EventLog')
)

process {
    foreach ($name in $ComputerName) {
        try {
            $os = Get-CimInstance Win32_OperatingSystem -ComputerName $name -ErrorAction Stop
            $disks = Get-CimInstance Win32_LogicalDisk -ComputerName $name `
                -Filter 'DriveType=3' -ErrorAction Stop

            $pendingReboot = Invoke-Command -ComputerName $name -ScriptBlock {
                (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
                (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
            } -ErrorAction SilentlyContinue

            $services = Get-Service -ComputerName $name -Name $ServiceName `
                -ErrorAction SilentlyContinue |
                ForEach-Object { "$($_.Name)=$($_.Status)" }

            [PSCustomObject]@{
                ComputerName  = $name
                OS            = $os.Caption
                UptimeDays    = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalDays, 1)
                MemoryUsedPct = [math]::Round(
                    100 * (1 - $os.FreePhysicalMemory / $os.TotalVisibleMemorySize), 1)
                Disks         = ($disks | ForEach-Object {
                    '{0} {1}GB free ({2}%)' -f $_.DeviceID,
                        [math]::Round($_.FreeSpace / 1GB, 1),
                        [math]::Round(100 * $_.FreeSpace / $_.Size, 0)
                }) -join '; '
                PendingReboot = [bool]$pendingReboot
                Services      = $services -join '; '
            }
        }
        catch {
            [PSCustomObject]@{
                ComputerName  = $name
                OS            = "ERROR: $($_.Exception.Message)"
                UptimeDays    = $null
                MemoryUsedPct = $null
                Disks         = $null
                PendingReboot = $null
                Services      = $null
            }
        }
    }
}
