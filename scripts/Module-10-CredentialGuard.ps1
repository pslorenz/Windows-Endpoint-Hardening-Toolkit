#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Module 10: Credential Guard and Session Security
    Isolates credentials with VBS/Credential Guard and enforces screen lock,
    session timeout, and logon security settings.

.NOTES
    Deploy via NinjaRMM: Run As System | Timeout: 60s
    Reboot required for Credential Guard.
    Test VPN/remote access clients first.
    LsaCfgFlags=2 enables Credential Guard WITHOUT UEFI lock (allows software rollback).
    Use LsaCfgFlags=1 only if you want UEFI lock (requires SecConfig.efi to revert).
#>

$EnableCredentialGuard = $true
$LsaCfgFlagsValue      = 2      # 2 = Enabled without UEFI lock (rollback-friendly), 1 = With UEFI lock
$ScreenLockMinutes     = 15
$ShowLogonBanner       = $true
$HideLastUsername      = $true
$RequireCtrlAltDel     = $false

$LogDir  = "$env:ProgramData\EndpointHardening"
$LogFile = "$LogDir\credguard-$(Get-Date -Format 'yyyyMMdd-HHmmss').log"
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

function Set-Reg {
    param([string]$Path, [string]$Name, $Value, [string]$Type = "DWord", [string]$Desc = "")
    try {
        if (-not (Test-Path $Path)) { New-Item -Path $Path -Force -ErrorAction Stop | Out-Null }
        Set-ItemProperty -Path $Path -Name $Name -Value $Value -Type $Type -Force -ErrorAction Stop
        if ($Desc) { Write-Log "  $Desc" }
    } catch { Write-Log "  FAIL: $Desc - $_" "ERROR" }
}

Write-Log "================================================================"
Write-Log "  MODULE 10: Credential Guard + Session Security"
Write-Log "  Computer: $env:COMPUTERNAME"
Write-Log "================================================================"

# ============================================================================
# 1. CREDENTIAL GUARD
# ============================================================================
if ($EnableCredentialGuard) {
    Write-Log ""
    Write-Log "--- Credential Guard ---"
    $vbsSupported = $false
    try {
        $devGuard = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction SilentlyContinue
        if ($devGuard) {
            $vbsAvailable = $devGuard.AvailableSecurityProperties
            $vbsRunning   = $devGuard.VirtualizationBasedSecurityStatus
            Write-Log "  VBS status: $vbsRunning (0=off, 1=enabled, 2=running)"
            Write-Log "  Available features: $($vbsAvailable -join ', ')"
            if ($vbsRunning -eq 2 -or $vbsAvailable -contains 1 -or $vbsAvailable -contains 2) {
                $vbsSupported = $true
            }
        }
    } catch {}

    if ($vbsSupported) {
        Set-Reg "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard" "EnableVirtualizationBasedSecurity" 1 "DWord" "VBS: Enabled"
        Set-Reg "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard" "RequirePlatformSecurityFeatures" 1 "DWord" "VBS: Require Secure Boot"
        Set-Reg "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" "LsaCfgFlags" $LsaCfgFlagsValue "DWord" "Credential Guard: LsaCfgFlags=$LsaCfgFlagsValue"
        Set-Reg "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" "Enabled" 1 "DWord" "HVCI: Enabled"
        Write-Log "Credential Guard configured (reboot required)" "SUCCESS"
    } else {
        Write-Log "Hardware does not support VBS - skipping Credential Guard" "WARN"
    }
}

# ============================================================================
# 2. SCREEN LOCK TIMEOUT
# ============================================================================
Write-Log ""
Write-Log "--- Screen Lock Timeout ---"
$timeoutSeconds = $ScreenLockMinutes * 60
$ssPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Control Panel\Desktop"
Set-Reg $ssPath "ScreenSaveActive" "1" "String" "Screensaver: Active"
Set-Reg $ssPath "ScreenSaverIsSecure" "1" "String" "Screensaver: Password protected"
Set-Reg $ssPath "ScreenSaveTimeOut" "$timeoutSeconds" "String" "Screensaver timeout: $ScreenLockMinutes minutes"

# Use Registry:: provider so we don't depend on an unmounted HKU: PSDrive
$ssUserPath = "Registry::HKEY_USERS\.DEFAULT\Control Panel\Desktop"
if (Test-Path "Registry::HKEY_USERS\.DEFAULT") {
    Set-Reg $ssUserPath "ScreenSaveActive" "1" "String" "Default user screensaver: Active"
    Set-Reg $ssUserPath "ScreenSaverIsSecure" "1" "String" "Default user screensaver: Locked"
    Set-Reg $ssUserPath "ScreenSaveTimeOut" "$timeoutSeconds" "String" "Default user timeout: $ScreenLockMinutes min"
}

Set-Reg "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "InactivityTimeoutSecs" $timeoutSeconds "DWord" "Machine inactivity lock: $ScreenLockMinutes min"
Write-Log "Screen lock configured: $ScreenLockMinutes minutes" "SUCCESS"

# ============================================================================
# 3. LOGON SECURITY
# ============================================================================
Write-Log ""
Write-Log "--- Logon Security ---"
$winlogonPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
$lsaPath      = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"

if ($HideLastUsername) {
    Set-Reg $winlogonPath "DontDisplayLastUserName" 1 "DWord" "Hide last username at login"
}

if ($RequireCtrlAltDel) {
    Set-Reg $winlogonPath "DisableCAD" 0 "DWord" "Require Ctrl+Alt+Del at login"
} else {
    Write-Log "  Ctrl+Alt+Del: Not enforced"
}

if ($ShowLogonBanner) {
    Set-Reg $winlogonPath "LegalNoticeCaption" "Authorized Use Only" "String" "Logon banner: Title"
    Set-Reg $winlogonPath "LegalNoticeText" "This system is for authorized use only. All activity is monitored and logged. Unauthorized access is prohibited and may result in legal action." "String" "Logon banner: Text"
}

Set-Reg "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" "CachedLogonsCount" "2" "String" "Cached logons: 2 (reduced from default 10)"
# Correct LSA path for LimitBlankPasswordUse
Set-Reg $lsaPath "LimitBlankPasswordUse" 1 "DWord" "Block blank password remote logon (LSA)"
Write-Log "Logon security configured" "SUCCESS"

# ============================================================================
# 4. ADDITIONAL SESSION HARDENING
# ============================================================================
Write-Log ""
Write-Log "--- Session Hardening ---"
Set-Reg $lsaPath "DisableDomainCreds" 1 "DWord" "Disable domain credential storage"
Set-Reg "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management" "ClearPageFileAtShutdown" 1 "DWord" "Clear page file on shutdown"
Write-Log "Session hardening configured" "SUCCESS"

Write-Log ""
Write-Log "================================================================"
Write-Log "  Credential Guard + Session Security complete."
Write-Log "  Reboot required for Credential Guard to activate."
Write-Log "  ROLLBACK:"
Write-Log "    Credential Guard (LsaCfgFlags=2): Set LsaCfgFlags to 0, reboot"
Write-Log "    Credential Guard (LsaCfgFlags=1): Requires SecConfig.efi workflow"
Write-Log "    Screen lock: Set InactivityTimeoutSecs to 0"
Write-Log "================================================================"

if ($script:ErrorCount -gt 0) { exit 1 } else { exit 0 }