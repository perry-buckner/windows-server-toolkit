# Windows Server Toolkit

Lab-safe, read-only PowerShell reporting scripts for Windows Server administrators, written by Perry Buckner — Windows Server OS owner for 5,000+ servers (2012 R2–2025) over 32 years at Travelers.

These are clean-room, original scripts written for public sharing. They contain no employer code, hostnames, or data. Every script is **read-only by default**: it reports, it does not change anything. Review before running in production, and test in a lab first.

## Scripts

| Script | What it does |
|---|---|
| [`scripts/Get-WSUSComplianceReport.ps1`](scripts/Get-WSUSComplianceReport.ps1) | Summarizes WSUS computer-group compliance: needed, failed, and pending-reboot counts per target group. |
| [`scripts/Get-PatchGapReport.ps1`](scripts/Get-PatchGapReport.ps1) | Lists servers that have not reported to WSUS recently or are missing approved updates, sorted worst-first. |
| [`scripts/Find-StaleADAccounts.ps1`](scripts/Find-StaleADAccounts.ps1) | Finds enabled AD user/computer accounts with no logon in N days. Report only — never disables or deletes. |
| [`scripts/Get-ServerHealthCheck.ps1`](scripts/Get-ServerHealthCheck.ps1) | Quick health snapshot for one or more servers: uptime, disk space, memory, key services, pending reboot. |

## Requirements

- Windows PowerShell 5.1 or PowerShell 7+
- WSUS scripts: run on (or against) a WSUS server with the `UpdateServices` module available
- AD script: `ActiveDirectory` module (RSAT) and read access to the domain
- Health check: WinRM/CIM access to target servers, or run locally

## Usage

Each script has comment-based help:

```powershell
Get-Help .\scripts\Get-WSUSComplianceReport.ps1 -Full
.\scripts\Get-PatchGapReport.ps1 -DaysSinceReport 14 -ExportCsv .\patch-gaps.csv
.\scripts\Find-StaleADAccounts.ps1 -DaysInactive 90
.\scripts\Get-ServerHealthCheck.ps1 -ComputerName SERVER01, SERVER02
```

## Contact

Perry Buckner — [LinkedIn](https://www.linkedin.com/in/perry-buckner) · buckner.perry@gmail.com · [perry-buckner.github.io](https://perry-buckner.github.io)
