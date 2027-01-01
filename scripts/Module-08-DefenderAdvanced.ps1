#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Module 8: Defender Advanced Configuration
    Cranks cloud protection, core protections, Controlled Folder Access,
    and Network Protection.

.DESCRIPTION
    1. Cloud Protection (High block level, extended timeout, SendSafeSamples default)
    2. Core Protection Enforcement (properly splatted Set-MpPreference)
    3. Controlled Folder Access (Audit mode by default; enumerates C:\Users\*\Downloads)
    4. Network Protection (Block mode)

    Controlled Folder Access workflow:
      Deploy in Audit mode -> collect Event ID 1124 for 2 weeks ->
      allowlist legitimate apps -> flip to Block mode (Event ID 1123 on block)

.NOTES
    Deploy via NinjaRMM: Run As System | Timeout: 60s
    Requires Defender as active AV. No reboot needed.
#>

$ControlledFolderMode = "Audit"             # "Audit", "Block", or "Off"
$SampleConsent        = "SendSafeSamples"   # "SendSafeSamples" (safer for SMB) or "SendAllSamples"

# Add apps here after reviewing Event ID 1124 audit logs
$AllowedApplications = @(
    # "C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"
    # "C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE"
)

$LogDir  = "$env:ProgramData\EndpointHardening"
$LogFile = "$LogDir\defender-advanced-$(Get-Date -Format 'yyyyMMdd-HHmmss').log"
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

Write-Log "================================================================"
Write-Log "  MODULE 8: Defender Advanced Configuration"
Write-Log "  Computer: $env:COMPUTERNAME"
Write-Log "================================================================"

# Pre-flight
try {
    $mpStatus = Get-MpComputerStatus -ErrorAction Stop
    if (-not $mpStatus.AntivirusEnabled) {
        Write-Log "Defender not active - cannot configure" "ERROR"
        exit 1
    }
    Write-Log "Defender active | Engine: $($mpStatus.AMEngineVersion)"
} catch {
    Write-Log "Cannot query Defender: $_" "ERROR"
    exit 1
}

# --- Cloud Protection ---
Write-Log ""
Write-Log "--- Cloud Protection ---"
try {
    Set-MpPreference -CloudBlockLevel 2 -ErrorAction Stop
    Write-Log "  Cloud block level: High"
    Set-MpPreference -CloudExtendedTimeout 50 -ErrorAction Stop
    Write-Log "  Cloud timeout: 50s (holds suspicious files for analysis)"
    Set-MpPreference -MAPSReporting Advanced -ErrorAction Stop
    Write-Log "  MAPS: Advanced"
    Set-MpPreference -SubmitSamplesConsent $SampleConsent -ErrorAction Stop
    Write-Log "  Sample submission: $SampleConsent"
    Write-Log "Cloud protection configured" "SUCCESS"
} catch {
    Write-Log "Cloud protection failed: $_" "ERROR"
}

# --- Core Protection Settings (fixed hashtable splatting) ---
Write-Log ""
Write-Log "--- Core Protection Enforcement ---"
$prefs = @(
    @("DisableBehaviorMonitoring",     $false, "Behavior monitoring"),
    @("DisableRealtimeMonitoring",     $false, "Real-time protection"),
    @("DisableIOAVProtection",         $false, "Download/attachment scanning"),
    @("DisableScanningNetworkFiles",   $false, "Network file scanning"),
    @("DisableRemovableDriveScanning", $false, "Removable drive scanning"),
    @("DisableEmailScanning",          $false, "Email scanning"),
    @("DisableArchiveScanning",        $false, "Archive scanning")
)
foreach ($p in $prefs) {
    try {
        $splat = @{
            $p[0]       = $p[1]
            ErrorAction = "Stop"
        }
        Set-MpPreference @splat
        Write-Log "  $($p[2]): Enabled"
    } catch {
        Write-Log "  FAILED $($p[2]): $_" "WARN"
    }
}
try { Set-MpPreference -PUAProtection Enabled -ErrorAction Stop; Write-Log "  PUA blocking: Enabled" } catch { Write-Log "  FAILED PUA blocking: $_" "WARN" }
try { Set-MpPreference -RandomizeScheduleTaskTimes $true -ErrorAction Stop; Write-Log "  Randomized scan times: On" } catch { Write-Log "  FAILED Randomized scan times: $_" "WARN" }
Write-Log "Core protection enforced" "SUCCESS"

# --- Controlled Folder Access (enumerates actual user Downloads folders) ---
Write-Log ""
Write-Log "--- Controlled Folder Access (Ransomware Protection) ---"
$cfaValue = switch ($ControlledFolderMode) { "Audit" { 2 } "Block" { 1 } "Off" { 0 } default { 2 } }
try {
    Set-MpPreference -EnableControlledFolderAccess $cfaValue -ErrorAction Stop
    Write-Log "  Mode: $ControlledFolderMode"

    if ($ControlledFolderMode -ne "Off") {
        $excludedProfiles = @("Public", "Default", "Default User", "All Users")
        $userDownloads = Get-ChildItem -Path "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -notin $excludedProfiles } |
            ForEach-Object { Join-Path $_.FullName "Downloads" } |
            Where-Object { Test-Path $_ }

        foreach ($folder in $userDownloads) {
            try {
                Add-MpPreference -ControlledFolderAccessProtectedFolders $folder -ErrorAction Stop
                Write-Log "  Protected: $folder"
            } catch {
                Write-Log "  FAILED to protect $folder : $_" "WARN"
            }
        }

        foreach ($app in $AllowedApplications) {
            if ($app -and (Test-Path $app)) {
                Add-MpPreference -ControlledFolderAccessAllowedApplications $app -ErrorAction SilentlyContinue
                Write-Log "  Allowlisted: $(Split-Path $app -Leaf)"
            }
        }
    }
    Write-Log "Controlled Folder Access configured" "SUCCESS"
} catch {
    Write-Log "CFA failed: $_" "ERROR"
}

# --- Network Protection ---
Write-Log ""
Write-Log "--- Network Protection ---"
try {
    Set-MpPreference -EnableNetworkProtection Enabled -ErrorAction Stop
    Write-Log "  Network Protection: Block mode"
    Write-Log "Network Protection configured" "SUCCESS"
} catch {
    Write-Log "Network Protection failed: $_" "ERROR"
}

# --- Summary ---
Write-Log ""
Write-Log "================================================================"
Write-Log "  Defender Advanced complete."
if ($ControlledFolderMode -eq "Audit") {
    Write-Log "  NEXT STEPS FOR CONTROLLED FOLDER ACCESS:"
    Write-Log "  1. Wait 2 weeks"
    Write-Log "  2. Review Event ID 1124 (Audit) / 1123 (Block)"
    Write-Log "  3. Add false-positive apps to `$AllowedApplications"
    Write-Log "  4. Change `$ControlledFolderMode to 'Block' and re-deploy"
}
Write-Log "  ROLLBACK:"
Write-Log "    Set-MpPreference -CloudBlockLevel 0"
Write-Log "    Set-MpPreference -EnableControlledFolderAccess 0"
Write-Log "    Set-MpPreference -EnableNetworkProtection Disabled"
Write-Log "================================================================"

if ($script:ErrorCount -gt 0) { exit 1 } else { exit 0 }