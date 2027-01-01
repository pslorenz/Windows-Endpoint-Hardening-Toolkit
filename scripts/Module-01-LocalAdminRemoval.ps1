#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Module 1: Local Admin Removal
    Creates a dedicated local admin account and downgrades daily local users to Standard.

.DESCRIPTION
    1. Creates (or resets) a local admin account "LocalITAdmin" with a unique CSPRNG password
    2. Displays the password ONCE on the interactive console (never logged to disk)
    3. Removes daily-use local accounts from the local Administrators group
    4. Leaves a breadcrumb in the local log (without any secret)

.PARAMETER UseRmm
    Skips the interactive Read-Host pause so the script can run unattended via RMM.

.NOTES
    Deploy via NinjaRMM: Run As System | Timeout: 120s (pass -UseRmm)
    Manual / non-RMM:    Run in elevated PowerShell (no switches needed)
    ROLLBACK:            net localgroup Administrators <username> /add
#>
[CmdletBinding()]
param(
    [switch]$UseRmm
)

$LogDir  = "$env:ProgramData\EndpointHardening"
$LogFile = "$LogDir\admin-removal-$(Get-Date -Format 'yyyyMMdd-HHmmss').log"
New-Item -Path $LogDir -ItemType Directory -Force -ErrorAction SilentlyContinue | Out-Null

$script:ErrorCount = 0

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $entry = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') [$Level] $Message"
    $entry | Out-File -Append -FilePath $LogFile -Encoding UTF8
    if ($Level -eq "ERROR") {
        $script:ErrorCount++
        Write-Host $entry -ForegroundColor Red
    } elseif ($Level -eq "WARN") {
        Write-Host $entry -ForegroundColor Yellow
    } elseif ($Level -eq "SUCCESS") {
        Write-Host $entry -ForegroundColor Green
    } else {
        Write-Host $entry
    }
}

function New-RandomPassword {
    param([int]$Length = 24)
    $upper   = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    $lower   = "abcdefghijkmnopqrstuvwxyz"
    $digits  = "23456789"
    $symbols = "!@#$%^&*()-_=+[]{}?"
    $all     = $upper + $lower + $digits + $symbols

    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $getChar = {
            param([string]$Charset)
            $bytes = New-Object byte[] 4
            $rng.GetBytes($bytes)
            $idx = [BitConverter]::ToUInt32($bytes, 0) % $Charset.Length
            return $Charset[$idx]
        }

        $chars = [System.Collections.Generic.List[char]]::new()
        $chars.Add((& $getChar $upper))
        $chars.Add((& $getChar $lower))
        $chars.Add((& $getChar $digits))
        $chars.Add((& $getChar $symbols))

        for ($i = $chars.Count; $i -lt $Length; $i++) {
            $chars.Add((& $getChar $all))
        }

        # Fisher-Yates shuffle
        for ($i = $chars.Count - 1; $i -gt 0; $i--) {
            $bytes = New-Object byte[] 4
            $rng.GetBytes($bytes)
            $j = [BitConverter]::ToUInt32($bytes, 0) % ($i + 1)
            $tmp = $chars[$i]
            $chars[$i] = $chars[$j]
            $chars[$j] = $tmp
        }

        return -join $chars
    } finally {
        $rng.Dispose()
    }
}

# ============================================================================
# CONFIGURATION
# ============================================================================
$AdminAccountName = "LocalITAdmin"
$AdminFullName    = "IT Administration Account"
$AdminDescription = "Managed IT Admin - Do not modify"
$PasswordLength   = 24

$Password = New-RandomPassword -Length $PasswordLength

# ============================================================================
# EXECUTION
# ============================================================================
Write-Log "================================================================"
Write-Log "  MODULE 1: Local Admin Removal"
Write-Log "  Computer: $env:COMPUTERNAME"
Write-Log "================================================================"

# Step 1: Create or update the local admin account
Write-Log ""
Write-Log "--- Step 1: Create/reset local admin account ---"
$existingAccount = Get-LocalUser -Name $AdminAccountName -ErrorAction SilentlyContinue
if ($existingAccount) {
    Write-Log "$AdminAccountName already exists - resetting password"
    try {
        $securePass = ConvertTo-SecureString $Password -AsPlainText -Force
        Set-LocalUser -Name $AdminAccountName -Password $securePass -ErrorAction Stop
        Enable-LocalUser -Name $AdminAccountName -ErrorAction SilentlyContinue
        Write-Log "Password reset successful" "SUCCESS"
    } catch {
        Write-Log "Password reset failed: $_" "ERROR"
        exit 1
    }
} else {
    try {
        $securePass = ConvertTo-SecureString $Password -AsPlainText -Force
        New-LocalUser -Name $AdminAccountName -Password $securePass `
            -FullName $AdminFullName -Description $AdminDescription `
            -PasswordNeverExpires -UserMayNotChangePassword `
            -ErrorAction Stop | Out-Null
        Write-Log "$AdminAccountName created" "SUCCESS"
    } catch {
        Write-Log "Account creation failed: $_" "ERROR"
        exit 1
    }
}

# Ensure it is in the Administrators group
try {
    Add-LocalGroupMember -Group "Administrators" -Member $AdminAccountName -ErrorAction Stop
    Write-Log "$AdminAccountName added to Administrators group"
} catch {
    if ($_.Exception.Message -notmatch "already a member") {
        Write-Log "Failed to add $AdminAccountName to Administrators: $_" "ERROR"
    }
}

# Hide the account from the login screen
$regPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList"
if (-not (Test-Path $regPath)) { New-Item -Path $regPath -Force | Out-Null }
Set-ItemProperty -Path $regPath -Name $AdminAccountName -Value 0 -Type DWord -Force -ErrorAction SilentlyContinue
Write-Log "$AdminAccountName hidden from login screen"

# Step 2: Identify daily-use local accounts that are currently local admins
Write-Log ""
Write-Log "--- Step 2: Identify users to downgrade ---"
$adminGroup     = Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue
$systemAccounts = @("Administrator", $AdminAccountName, "DefaultAccount", "WDAGUtilityAccount")

$usersToDowngrade = @()
foreach ($member in $adminGroup) {
    $name = $member.Name.Split('\')[-1]
    if ($name -notin $systemAccounts -and $member.ObjectClass -eq "User" -and $member.PrincipalSource -eq "Local") {
        $usersToDowngrade += $name
        Write-Log "  Found: $name (will downgrade to Standard User)"
    }
}

if ($usersToDowngrade.Count -eq 0) {
    Write-Log "No daily-use local accounts found in Administrators group" "WARN"
    Write-Log "Users may already be standard users, or using domain/Entra ID accounts"
} else {
    Write-Log ""
    Write-Log "--- Step 3: Downgrade users to Standard ---"
    foreach ($user in $usersToDowngrade) {
        try {
            Remove-LocalGroupMember -Group "Administrators" -Member $user -ErrorAction Stop
            Add-LocalGroupMember -Group "Users" -Member $user -ErrorAction SilentlyContinue
            Write-Log "  DOWNGRADED: $user -> Standard User" "SUCCESS"
        } catch {
            Write-Log "  FAILED to downgrade $user : $_" "ERROR"
        }
    }
}

# ============================================================================
# OUTPUT - Secret is NEVER written to $LogFile
# ============================================================================
Write-Log ""
Write-Log "================================================================"
Write-Log "  RESULTS"
Write-Log "  Computer:         $env:COMPUTERNAME"
Write-Log "  Admin Account:    $AdminAccountName"
Write-Log "  Users downgraded: $($usersToDowngrade -join ', ')"
Write-Log "  ROLLBACK:         net localgroup Administrators <username> /add"
Write-Log "================================================================"

if (-not $UseRmm) {
    Write-Host ""
    Write-Host "========================================================" -ForegroundColor Red
    Write-Host "  ONE-TIME PASSWORD (NOT saved to disk log):" -ForegroundColor Red
    Write-Host "  $Password" -ForegroundColor Yellow
    Write-Host "========================================================" -ForegroundColor Red
    Write-Host ""
    Read-Host "Copy this password into your password manager, then press Enter to close" | Out-Null
} else {
    # RMM mode: uncomment custom field line below and avoid printing to stdout if your RMM logs activity output
    # Ninja-Property-Set localAdminAccount $AdminAccountName
    # Ninja-Property-Set localAdminPassword $Password
    Write-Log "RMM mode enabled: password not written to disk log. Configure Ninja-Property-Set to capture it." "WARN"
}

if ($script:ErrorCount -gt 0) { exit 1 } else { exit 0 }