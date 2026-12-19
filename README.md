# Windows Server Toolkit

Lab-safe PowerShell scripts for Windows Server administrators, written by Perry Buckner — Windows Server OS owner for 5,000+ servers (2012 R2–2025) over 32 years at Travelers.

These are clean-room, original scripts written for public sharing. They contain no employer code, hostnames, or data. The reporting scripts are **read-only**: they report, they do not change anything. The one exception is the onboarding script, which creates AD accounts — it supports `-WhatIf`, and you should always dry-run it first. Review before running in production, and test in a lab first.

## Scripts

| Script | What it does |
|---|---|
| [`scripts/Get-WSUSComplianceReport.ps1`](scripts/Get-WSUSComplianceReport.ps1) | Summarizes WSUS computer-group compliance: needed, failed, and pending-reboot counts per target group. |
| [`scripts/Get-PatchGapReport.ps1`](scripts/Get-PatchGapReport.ps1) | Lists servers that have not reported to WSUS recently or are missing approved updates, sorted worst-first. |
| [`scripts/Find-StaleADAccounts.ps1`](scripts/Find-StaleADAccounts.ps1) | Finds enabled AD user/computer accounts with no logon in N days. Report only — never disables or deletes. |
| [`scripts/Get-ServerHealthCheck.ps1`](scripts/Get-ServerHealthCheck.ps1) | Quick health snapshot for one or more servers: uptime, disk space, memory, key services, pending reboot. |
| [`scripts/New-ADUserOnboarding.ps1`](scripts/New-ADUserOnboarding.ps1) | Creates AD accounts from a CSV (FirstName, LastName, UserID, 5-hex-digit EmployeeID, SecretSeed). Temporary password is derived from a SHA-256 hash — never plaintext — with forced change at next logon and `PasswordNeverExpires` explicitly off. Supports `-WhatIf`. **This one writes to AD.** |

## Requirements

- Windows PowerShell 5.1 or PowerShell 7+
- WSUS scripts: run on (or against) a WSUS server with the `UpdateServices` module available
- AD scripts: `ActiveDirectory` module (RSAT); read access for reporting, create-user permission in the target OU for onboarding
- Health check: WinRM/CIM access to target servers, or run locally

## Usage

Each script has comment-based help:

```powershell
Get-Help .\scripts\Get-WSUSComplianceReport.ps1 -Full
.\scripts\Get-PatchGapReport.ps1 -DaysSinceReport 14 -ExportCsv .\patch-gaps.csv
.\scripts\Find-StaleADAccounts.ps1 -DaysInactive 90
.\scripts\Get-ServerHealthCheck.ps1 -ComputerName SERVER01, SERVER02
```

## Onboarding (creates AD accounts)

Sample input with fake data only: [`examples/New-ADUserOnboarding.sample.csv`](examples/New-ADUserOnboarding.sample.csv)

```powershell
# Dry run first — changes nothing
.\scripts\New-ADUserOnboarding.ps1 -CsvPath .\new-hires.csv `
    -Domain example.com `
    -OrganizationalUnitPath "OU=Users,DC=example,DC=com" -WhatIf

# Real run, with a summary report (no passwords or seeds in it)
.\scripts\New-ADUserOnboarding.ps1 -CsvPath .\new-hires.csv `
    -Domain example.com `
    -OrganizationalUnitPath "OU=Users,DC=example,DC=com" `
    -ReportCsv .\onboarding-report.csv
```

CSV columns: `FirstName`, `LastName`, `UserID` (sAMAccountName/UPN prefix), `EmployeeID` (exactly 5 hex digits), `SecretSeed` (birthday or last 4 of SSN). The seed is never used as a plaintext password: the temporary password is derived from `SHA-256("userid|EMPLOYEEID|SecretSeed")` and mapped to a 16-character upper/lower/digit/symbol password. Passwords and seeds are never printed or logged. Every account gets explicit settings — `ChangePasswordAtLogon $true`, `PasswordNeverExpires $false`, `CannotChangePassword $false` — and existing UserIDs/EmployeeIDs are skipped.

**Trade-off, honestly:** hashing is not encryption, and the derivation is deterministic — the same inputs always regenerate the same temporary password. Convenient if the new hire loses it before first logon, but a birthday/last-4 is low-entropy, so anyone who knows the algorithm and guesses the seed can reproduce it. The forced change at next logon is the main mitigation, plus: deliver the temporary password out-of-band through HR/manager (never email), create accounts close to the start date or with `-Enabled $false` until day one, and protect then securely delete the input CSV — it holds the seed values in plaintext.

## Contact

Perry Buckner — [LinkedIn](https://www.linkedin.com/in/perry-buckner) · buckner.perry@gmail.com · [perry-buckner.github.io](https://perry-buckner.github.io)
