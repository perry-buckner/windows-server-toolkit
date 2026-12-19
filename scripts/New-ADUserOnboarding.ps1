<#
.SYNOPSIS
    Creates Active Directory user accounts from a CSV file (onboarding).

.DESCRIPTION
    Reads a CSV with one row per new hire and creates an AD account for
    each row that does not already exist. Unlike the reporting scripts in
    this toolkit, this script CHANGES Active Directory. Run it with
    -WhatIf first, and test in a lab before production use.

    Required CSV columns:
        FirstName   Given name, e.g. Jane
        LastName    Surname, e.g. Doe
        UserID      Short name used as sAMAccountName and UPN prefix,
                    e.g. jdoe (1-20 chars: letters, digits, . _ -)
        EmployeeID  Exactly 5 hexadecimal digits, e.g. 0A3F9
        SecretSeed  Birthday or last 4 of SSN, used only as an input to
                    the temporary-password hash (see below)

    Temporary password: the script never uses the SecretSeed as (part of)
    a plaintext password. It computes HMAC-SHA256, keyed by a secret
    pepper, over "userid|EMPLOYEEID|SecretSeed" and derives a
    16-character password with upper, lower, digit, and symbol
    characters from the hash bytes. The pepper, password, and seed are
    never printed, logged, or written to the summary report.

    The pepper comes from the AD_ONBOARDING_PEPPER environment variable
    (or the -Pepper SecureString parameter) and must be at least 16
    characters. The script fails closed if it is missing or too short.
    Store the pepper in a vault or secret manager and inject it at run
    time; never put it in the repo, the CSV, or a script.

    TRADE-OFF, READ THIS: hashing is not encryption, and the derivation
    is deterministic for a given pepper, so the same UserID +
    EmployeeID + SecretSeed + pepper always regenerates the same
    temporary password (convenient if the new hire loses it before
    first logon). But the recipe is public and a birthday or
    last-4-SSN is low-entropy (~10,000 guesses), so a plain hash would
    be reproducible by anyone. The pepper fixes that: without it, the
    password cannot be reproduced or brute-forced offline. Rotating
    the pepper changes every derived temporary password, so rotate
    only when no pending first logons depend on the old one. Still
    mitigate by (1) forcing a password change at next logon, which
    this script always does, (2) delivering the temporary password
    out-of-band through HR/manager, never by email, (3) creating the
    account as close to the start date as practical, or with
    -Enabled $false until day one, and (4) protecting and then
    securely deleting the input CSV, which contains the seed values
    in plaintext.

    Every account is created with explicit settings: enabled state as
    specified, ChangePasswordAtLogon $true, PasswordNeverExpires
    $false, CannotChangePassword $false. Nothing is left to defaults.

.PARAMETER CsvPath
    Path to the onboarding CSV file.

.PARAMETER Domain
    DNS domain for the userPrincipalName suffix, e.g. example.com.
    The UPN becomes UserID@Domain.

.PARAMETER OrganizationalUnitPath
    Distinguished name of the OU where accounts are created, e.g.
    "OU=Users,OU=HQ,DC=example,DC=com".

.PARAMETER Server
    Optional domain controller to target for all AD operations.

.PARAMETER Enabled
    Whether new accounts are enabled. Default $true. Use $false to
    pre-create accounts disabled until the start date.

.PARAMETER Description
    Description stamped on each account. Default
    "New hire account (onboarding script)".

.PARAMETER Pepper
    Optional SecureString pepper overriding the AD_ONBOARDING_PEPPER
    environment variable. At least 16 characters. Prefer injecting the
    environment variable from a vault/secret manager at run time.

.PARAMETER ReportCsv
    Optional path to write the per-row summary (UserID, EmployeeID,
    Status, Detail) as CSV. Contains no passwords or seed values.

.EXAMPLE
    .\New-ADUserOnboarding.ps1 -CsvPath .\new-hires.csv `
        -Domain example.com `
        -OrganizationalUnitPath "OU=Users,DC=example,DC=com" -WhatIf

    Dry run: shows what would be created, changes nothing.

.EXAMPLE
    .\New-ADUserOnboarding.ps1 -CsvPath .\new-hires.csv `
        -Domain example.com `
        -OrganizationalUnitPath "OU=Users,DC=example,DC=com" `
        -ReportCsv .\onboarding-report.csv

.NOTES
    Maintainer: Perry Buckner (github.com/perry-buckner)
    Requires the ActiveDirectory module (RSAT) and permission to create
    user objects in the target OU. Existing sAMAccountNames and
    EmployeeIDs are skipped, not modified. Supports -WhatIf/-Confirm.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$CsvPath,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$')]
    [string]$Domain,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$OrganizationalUnitPath,

    [string]$Server,

    [bool]$Enabled = $true,

    [ValidateNotNullOrEmpty()]
    [string]$Description = 'New hire account (onboarding script)',

    [string]$ReportCsv,

    [System.Security.SecureString]$Pepper
)

function Get-DerivedTemporaryPassword {
    <#
    .SYNOPSIS
        Derives a complex temporary password from an HMAC-SHA256 hash.
    .DESCRIPTION
        HMACs "userid|EMPLOYEEID|SecretSeed" with the pepper key and
        maps hash bytes onto
        character classes so the result always contains upper, lower,
        digit, and symbol characters. Returns a SecureString built
        character by character, so the password never exists as a
        plaintext string in the script.
    #>
    [CmdletBinding()]
    [OutputType([System.Security.SecureString])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$UserID,

        [Parameter(Mandatory = $true)]
        [string]$EmployeeID,

        [Parameter(Mandatory = $true)]
        [string]$SecretSeed,

        [Parameter(Mandatory = $true)]
        [byte[]]$PepperKey
    )

    $upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ'
    $lower = 'abcdefghijkmnpqrstuvwxyz'
    $digit = '23456789'
    $symbol = '!@#$%^&*()-_=+'
    $all = $upper + $lower + $digit + $symbol

    $hashInput = '{0}|{1}|{2}' -f $UserID.ToLowerInvariant(),
        $EmployeeID.ToUpperInvariant(), $SecretSeed.Trim()
    $hmac = [System.Security.Cryptography.HMACSHA256]::new($PepperKey)
    try {
        $hashBytes = $hmac.ComputeHash(
            [System.Text.Encoding]::UTF8.GetBytes($hashInput))
    }
    finally {
        $hmac.Dispose()
        $hashInput = $null
    }

    $chars = [System.Collections.Generic.List[char]]::new()
    $chars.Add($upper[$hashBytes[0] % $upper.Length])
    $chars.Add($lower[$hashBytes[1] % $lower.Length])
    $chars.Add($digit[$hashBytes[2] % $digit.Length])
    $chars.Add($symbol[$hashBytes[3] % $symbol.Length])
    for ($i = 4; $i -lt 16; $i++) {
        $chars.Add($all[$hashBytes[$i] % $all.Length])
    }

    # Deterministic shuffle so the guaranteed character classes are not
    # always in the first four positions.
    for ($i = $chars.Count - 1; $i -gt 0; $i--) {
        $j = $hashBytes[16 + ($chars.Count - 1 - $i)] % ($i + 1)
        $swap = $chars[$i]
        $chars[$i] = $chars[$j]
        $chars[$j] = $swap
    }
    [System.Array]::Clear($hashBytes, 0, $hashBytes.Length)

    $secure = [System.Security.SecureString]::new()
    foreach ($char in $chars) {
        $secure.AppendChar($char)
    }
    $chars.Clear()
    $secure.MakeReadOnly()
    return $secure
}

# Resolve the pepper first and fail closed: without it, the public
# derivation recipe plus a low-entropy seed would let anyone reproduce
# the temporary passwords offline.
$pepperText = $null
if ($Pepper) {
    $pepperPointer = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Pepper)
    try {
        $pepperText = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($pepperPointer)
    }
    finally {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pepperPointer)
    }
}
else {
    $pepperText = $env:AD_ONBOARDING_PEPPER
}
if (-not $pepperText -or $pepperText.Length -lt 16) {
    throw ('Pepper missing or too short: set the AD_ONBOARDING_PEPPER ' +
        'environment variable (from a vault/secret manager) or pass ' +
        '-Pepper as a SecureString, at least 16 characters. Refusing ' +
        'to derive passwords without it.')
}
$pepperKey = [System.Text.Encoding]::UTF8.GetBytes($pepperText)
$pepperText = $null

Import-Module ActiveDirectory -ErrorAction Stop

if (-not (Test-Path -LiteralPath $CsvPath)) {
    throw "CSV file not found: $CsvPath"
}

$rows = @(Import-Csv -LiteralPath $CsvPath)
if ($rows.Count -eq 0) {
    throw "CSV file contains no data rows: $CsvPath"
}

$requiredColumns = 'FirstName', 'LastName', 'UserID', 'EmployeeID', 'SecretSeed'
$presentColumns = $rows[0].PSObject.Properties.Name
foreach ($column in $requiredColumns) {
    if ($column -notin $presentColumns) {
        throw "CSV is missing required column: $column"
    }
}

$serverParameter = @{}
if ($Server) {
    $serverParameter.Server = $Server
}

$results = [System.Collections.Generic.List[object]]::new()

foreach ($row in $rows) {
    $firstName = ([string]$row.FirstName).Trim()
    $lastName = ([string]$row.LastName).Trim()
    $userID = ([string]$row.UserID).Trim()
    $employeeID = ([string]$row.EmployeeID).Trim().ToUpperInvariant()
    $secretSeed = ([string]$row.SecretSeed).Trim()

    $status = $null
    $detail = $null

    if (-not $firstName -or -not $lastName) {
        $status = 'Failed'
        $detail = 'FirstName and LastName are required.'
    }
    elseif ($userID -notmatch '^[A-Za-z0-9._-]{1,20}$') {
        $status = 'Failed'
        $detail = 'UserID must be 1-20 chars: letters, digits, dot, underscore, hyphen.'
    }
    elseif ($employeeID -notmatch '^[0-9A-F]{5}$') {
        $status = 'Failed'
        $detail = 'EmployeeID must be exactly 5 hexadecimal digits.'
    }
    elseif ($secretSeed.Length -lt 4) {
        $status = 'Failed'
        $detail = 'SecretSeed is missing or too short.'
    }

    if (-not $status) {
        try {
            $existingByID = Get-ADUser @serverParameter -ErrorAction Stop `
                -Filter "SamAccountName -eq '$userID'" -Properties EmployeeID
            $existingByEmployee = Get-ADUser @serverParameter -ErrorAction Stop `
                -Filter "EmployeeID -eq '$employeeID'" -Properties EmployeeID

            if ($existingByID) {
                $status = 'Skipped'
                $detail = 'sAMAccountName already exists; account left unchanged.'
            }
            elseif ($existingByEmployee) {
                $status = 'Skipped'
                $detail = 'EmployeeID already exists on another account; left unchanged.'
            }
            elseif ($PSCmdlet.ShouldProcess(
                    "$userID ($firstName $lastName, EmployeeID $employeeID)",
                    'Create AD user account')) {
                $accountPassword = Get-DerivedTemporaryPassword `
                    -UserID $userID -EmployeeID $employeeID `
                    -SecretSeed $secretSeed -PepperKey $pepperKey

                New-ADUser @serverParameter -ErrorAction Stop `
                    -Name "$firstName $lastName" `
                    -DisplayName "$firstName $lastName" `
                    -GivenName $firstName `
                    -Surname $lastName `
                    -SamAccountName $userID `
                    -UserPrincipalName "$userID@$Domain" `
                    -EmployeeID $employeeID `
                    -AccountPassword $accountPassword `
                    -Enabled $Enabled `
                    -ChangePasswordAtLogon $true `
                    -PasswordNeverExpires $false `
                    -CannotChangePassword $false `
                    -Path $OrganizationalUnitPath `
                    -Description $Description

                $accountPassword.Dispose()
                $status = 'Created'
                $detail = "Created in $OrganizationalUnitPath; " +
                    'password change forced at next logon.'
            }
            else {
                $status = 'WhatIf'
                $detail = 'Would create account; nothing changed.'
            }
        }
        catch {
            $status = 'Failed'
            $detail = $_.Exception.Message
        }
        finally {
            $secretSeed = $null
        }
    }

    $results.Add([PSCustomObject]@{
            UserID     = $userID
            EmployeeID = $employeeID
            Status     = $status
            Detail     = $detail
        })
}

$results | Format-Table UserID, EmployeeID, Status, Detail -AutoSize

$created = @($results | Where-Object { $_.Status -eq 'Created' }).Count
$skipped = @($results | Where-Object { $_.Status -eq 'Skipped' }).Count
$failed = @($results | Where-Object { $_.Status -eq 'Failed' }).Count
$whatIf = @($results | Where-Object { $_.Status -eq 'WhatIf' }).Count
$summary = ("Onboarding summary: {0} created, {1} skipped, " +
    "{2} failed, {3} what-if, {4} total. No passwords or seed values " +
    'were logged.') -f $created, $skipped, $failed, $whatIf, $results.Count
Write-Information $summary -InformationAction Continue

if ($ReportCsv) {
    $results | Export-Csv -LiteralPath $ReportCsv -NoTypeInformation
    Write-Information "Wrote summary report to $ReportCsv" `
        -InformationAction Continue
}

[System.Array]::Clear($pepperKey, 0, $pepperKey.Length)
