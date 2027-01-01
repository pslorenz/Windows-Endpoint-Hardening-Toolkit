#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Module 5: BitLocker Silent Enablement
    Encrypts the OS drive with BitLocker (XTS-AES-256) and handles the
    recovery key without leaving plaintext secrets in C:\ProgramData.

.PARAMETER UseRmm
    Skips the interactive Read-Host pause for unattended RMM deployment.

.PARAMETER ExportKeyPath
    Optional explicit file path (for example, E:\bitlocker-key.txt on a USB drive)
    to export the recovery key. Nothing is written to disk unless specified.

.NOTES
    Deploy via NinjaRMM: Run As System | Timeout: 120s (pass -UseRmm)
    Manual / non-RMM:    Run in elevated PowerShell
    FALLBACK RETRIEVAL:  manage-bde -protectors -get C:
    ROLLBACK:            manage-bde -off C:
#>
[CmdletBinding()]
param(
    [switch]$UseRmm,
    [string]$ExportKeyPath
)

$LogDir  = "$env:ProgramData\EndpointHardening"
$LogFile = "$LogDir\bitlocker-$(Get-Date -Format 'yyyyMMdd-HHmmss').log"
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
Write-Log "  MODULE 5: BitLocker Enablement"
Write-Log "  Computer: $env:COMPUTERNAME"
Write-Log "================================================================"

# ============================================================================
# PRE-FLIGHT CHECKS
# ============================================================================
Write-Log ""
Write-Log "--- Pre-flight checks ---"

$blStatus = Get-BitLockerVolume -MountPoint "C:" -ErrorAction SilentlyContinue
if ($blStatus) {
    Write-Log "  Current protection: $($blStatus.ProtectionStatus)"
    Write-Log "  Encryption %:       $($blStatus.EncryptionPercentage)"
    Write-Log "  Volume status:      $($blStatus.VolumeStatus)"

    if ($blStatus.ProtectionStatus -eq "On") {
        Write-Log "BitLocker is already ON and protecting C:" "SUCCESS"
        $existingKey = $blStatus.KeyProtector | Where-Object { $_.KeyProtectorType -eq "RecoveryPassword" } | Select-Object -First 1
        if ($existingKey -and -not $UseRmm) {
            Write-Host ""
            Write-Host "========================================================" -ForegroundColor Green
            Write-Host "  EXISTING RECOVERY KEY (verify saved safely):" -ForegroundColor Green
            Write-Host "  Key ID:   $($existingKey.KeyProtectorId)" -ForegroundColor Yellow
            Write-Host "  Recovery: $($existingKey.RecoveryPassword)" -ForegroundColor Yellow
            Write-Host "========================================================" -ForegroundColor Green
            Read-Host "Press Enter to close" | Out-Null
        }
        exit 0
    }
}

$tpm = Get-Tpm -ErrorAction SilentlyContinue
if (-not $tpm -or -not $tpm.TpmPresent) {
    Write-Log "TPM not present - BitLocker requires TPM 2.0" "ERROR"
    exit 1
}
if (-not $tpm.TpmReady) {
    Write-Log "TPM present but not ready - check BIOS/UEFI configuration" "ERROR"
    exit 1
}
Write-Log "  TPM: Present and ready (version $($tpm.ManufacturerVersion))"

$osDrive = Get-Volume -DriveLetter C -ErrorAction SilentlyContinue
if (-not $osDrive -or $osDrive.FileSystemType -ne "NTFS") {
    Write-Log "C: is not NTFS - BitLocker requires NTFS" "ERROR"
    exit 1
}
Write-Log "  File system: NTFS"
Write-Log "  Drive size:  $([math]::Round($osDrive.Size / 1GB, 1)) GB"
Write-Log "Pre-flight checks passed" "SUCCESS"

# ============================================================================
# ENABLE BITLOCKER
# ============================================================================
Write-Log ""
Write-Log "--- Enabling BitLocker ---"
try {
    Enable-BitLocker -MountPoint "C:" `
        -TpmProtector `
        -EncryptionMethod XtsAes256 `
        -UsedSpaceOnly `
        -SkipHardwareTest `
        -ErrorAction Stop | Out-Null
    Write-Log "  TPM protector added"

    Add-BitLockerKeyProtector -MountPoint "C:" `
        -RecoveryPasswordProtector `
        -ErrorAction Stop | Out-Null
    Write-Log "  Recovery Password protector added"

    Start-Sleep -Seconds 2
    $blVolume    = Get-BitLockerVolume -MountPoint "C:"
    $recoveryKey = $blVolume.KeyProtector | Where-Object { $_.KeyProtectorType -eq "RecoveryPassword" } | Select-Object -First 1

    if ($recoveryKey) {
        if ($ExportKeyPath) {
            @"
Computer:     $env:COMPUTERNAME
Date:         $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
Key ID:       $($recoveryKey.KeyProtectorId)
Recovery Key: $($recoveryKey.RecoveryPassword)
"@ | Out-File -FilePath $ExportKeyPath -Encoding UTF8 -Force
            Write-Log "  Recovery key exported to explicit path: $ExportKeyPath"
        }

        if (-not $UseRmm) {
            Write-Host ""
            Write-Host "================================================================" -ForegroundColor Red
            Write-Host "  BITLOCKER RECOVERY KEY (NOT saved to C:\ProgramData)" -ForegroundColor Red
            Write-Host "  Save to your password manager, Microsoft account, or Entra ID" -ForegroundColor Red
            Write-Host ""
            Write-Host "  Computer:  $env:COMPUTERNAME" -ForegroundColor Yellow
            Write-Host "  Key ID:    $($recoveryKey.KeyProtectorId)" -ForegroundColor Yellow
            Write-Host "  Recovery:  $($recoveryKey.RecoveryPassword)" -ForegroundColor Yellow
            Write-Host "================================================================" -ForegroundColor Red
            Write-Host ""
            Read-Host "Press Enter after saving the recovery key" | Out-Null
        } else {
            # NinjaRMM custom field (uncomment and adjust)
            # Ninja-Property-Set bitlockerRecoveryKey "$($recoveryKey.RecoveryPassword)"
            # Ninja-Property-Set bitlockerKeyId "$($recoveryKey.KeyProtectorId)"
            Write-Log "RMM mode enabled: recovery key not written to disk log." "WARN"
        }
    }

    Write-Log "BitLocker encryption started in the background" "SUCCESS"
} catch {
    Write-Log "BitLocker enablement failed: $_" "ERROR"
    exit 1
}

Write-Log ""
Write-Log "================================================================"
Write-Log "  BitLocker enablement complete."
Write-Log "  Check progress: manage-bde -status C:"
Write-Log "  Retrieve key:   manage-bde -protectors -get C:"
Write-Log "  ROLLBACK:       manage-bde -off C:"
Write-Log "================================================================"

if ($script:ErrorCount -gt 0) { exit 1 } else { exit 0 }