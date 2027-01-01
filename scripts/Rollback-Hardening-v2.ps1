#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    ROLLBACK for Harden-Endpoint-v2.ps1 (v2.1)
    Reverts hardening changes using the pre-hardening-state JSON snapshot when available.
    Deploy via NinjaRMM (Run As: System)

.NOTES
    Safe items left in place (no reason to revert):
      - PowerShell Logging (harmless, still useful)
      - PowerShell v2 disabled (no legitimate use)
      - Audit policies (harmless, still useful)
      - SMBv1 disabled (no legitimate use on Win 11)
      - Windows Update settings (always want this)
      - Security event log size increases
      - Mark-of-the-Web preservation (SaveZoneInformation=2)
#>

$LogDir = "$env:ProgramData\EndpointHardening"

# Locate the latest pre-hardening JSON snapshot (if present)
$snapshot = $null
$snapshotFile = Get-ChildItem -Path $LogDir -Filter "pre-hardening-state-*.json" -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 1

Write-Host ""
Write-Host "================================================================" -ForegroundColor Yellow
Write-Host "  ROLLBACK: Harden-Endpoint-v2.ps1 (v2.1)" -ForegroundColor Yellow
Write-Host "================================================================" -ForegroundColor Yellow
Write-Host ""

if ($snapshotFile) {
    try {
        $snapshot = Get-Content -Path $snapshotFile.FullName -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        Write-Host "  Using snapshot: $($snapshotFile.Name)" -ForegroundColor Gray
    } catch {
        Write-Host "  WARN: Could not parse snapshot ($($snapshotFile.Name)): $_" -ForegroundColor Yellow
        $snapshot = $null
    }
} else {
    Write-Host "  WARN: No pre-hardening-state-*.json snapshot found in $LogDir" -ForegroundColor Yellow
    Write-Host "        Falling back to safe defaults (DNS skipped, targeted ASR disabled)." -ForegroundColor Gray
}
Write-Host ""

# 1. Unblock WScript/CScript
Write-Host "[1] Unblocking WScript/CScript..." -ForegroundColor Cyan
@("wscript.exe", "cscript.exe") | ForEach-Object {
    $p = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$_"
    if (Test-Path $p) { Remove-Item -Path $p -Recurse -Force -ErrorAction SilentlyContinue }
    Write-Host "     Unblocked: $_" -ForegroundColor Green
}

# 2. Remove Constrained Language Mode
Write-Host "[2] Removing Constrained Language Mode..." -ForegroundColor Cyan
[System.Environment]::SetEnvironmentVariable("__PSLockdownPolicy", $null, "Machine")
Write-Host "     Removed" -ForegroundColor Green

# 3. Revert ONLY the 15 ASR rules applied by Harden-Endpoint-v2.ps1
Write-Host "[3] Reverting the 15 toolkit ASR rules..." -ForegroundColor Cyan
$toolkitAsrGuids = @(
    "BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550",
    "D4F940AB-401B-4EFC-AADC-AD5F3C50688A",
    "D3E037E1-3EB8-44C8-A917-57927947596D",
    "5BEB7EFE-FD9A-4556-801D-275E5FFC04CC",
    "D1E49AAC-8F56-4280-B9BA-993A6D77406C",
    "B2B3F03D-6A65-4F7B-A9C7-1C7EF74A9BA4",
    "9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2",
    "92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B",
    "56A863A9-875E-4185-98A7-B882C64B5CE5",
    "C1DB55AB-C21A-4637-BB3F-A12568109D35",
    "3B576869-A4EC-4529-8536-B80A7769E899",
    "75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84",
    "26190899-1602-49E8-8B27-EB1D0A1CE869",
    "E6DB77E5-3DF2-4CF1-B95A-636979351E5B",
    "7674BA52-37EB-4A4F-A9A1-F0F9A1619A2C"
)

try {
    $preAsrMap = @{}
    if ($snapshot -and $snapshot.ASRRules) {
        foreach ($r in @($snapshot.ASRRules)) {
            if ($r.Id) { $preAsrMap[$r.Id.ToUpper()] = [int]$r.Action }
        }
    }

    $restoreIds     = [System.Collections.Generic.List[string]]::new()
    $restoreActions = [System.Collections.Generic.List[int]]::new()

    foreach ($guid in $toolkitAsrGuids) {
        $key = $guid.ToUpper()
        $restoreIds.Add($guid)
        if ($preAsrMap.ContainsKey($key)) {
            $restoreActions.Add($preAsrMap[$key])
        } else {
            $restoreActions.Add(0) # Disable only if it was not present before hardening
        }
    }

    Set-MpPreference -AttackSurfaceReductionRules_Ids $restoreIds.ToArray() `
                     -AttackSurfaceReductionRules_Actions $restoreActions.ToArray() -ErrorAction Stop

    if ($preAsrMap.Count -gt 0) {
        Write-Host "     15 toolkit ASR rules reverted to snapshot state (unrelated rules untouched)" -ForegroundColor Green
    } else {
        Write-Host "     15 toolkit ASR rules disabled (unrelated rules untouched)" -ForegroundColor Green
    }
} catch {
    Write-Host "     ASR rollback skipped: $_" -ForegroundColor Gray
}

# 4. Remove MSI restrictions
Write-Host "[4] Removing MSI restrictions..." -ForegroundColor Cyan
$msiPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer"
@("DisableMSI", "DisableUserInstalls", "AlwaysInstallElevated") | ForEach-Object {
    Remove-ItemProperty -Path $msiPath -Name $_ -ErrorAction SilentlyContinue
}
Remove-ItemProperty -Path "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer" -Name "AlwaysInstallElevated" -ErrorAction SilentlyContinue
Write-Host "     MSI restrictions removed" -ForegroundColor Green

# 5. Restore DNS from snapshot (do NOT blindly wipe unrelated static DNS)
Write-Host "[5] Restoring DNS configuration..." -ForegroundColor Cyan
if ($snapshot -and $snapshot.DNS) {
    foreach ($entry in @($snapshot.DNS)) {
        $adapter = Get-NetAdapter -InterfaceIndex $entry.InterfaceIndex -ErrorAction SilentlyContinue
        if (-not $adapter) {
            $adapter = Get-NetAdapter -Name $entry.InterfaceAlias -ErrorAction SilentlyContinue
        }
        if (-not $adapter) {
            Write-Host "     Skipped missing adapter: $($entry.InterfaceAlias)" -ForegroundColor Gray
            continue
        }

        try {
            $origServers = @($entry.ServerAddresses | Where-Object { $_ })
            if ($origServers.Count -gt 0) {
                Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ServerAddresses $origServers -ErrorAction Stop
                Write-Host "     Restored static DNS on $($adapter.Name): $($origServers -join ', ')" -ForegroundColor Green
            } else {
                Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ResetServerAddresses -ErrorAction Stop
                Write-Host "     Reset DNS to DHCP on $($adapter.Name)" -ForegroundColor Green
            }
        } catch {
            Write-Host "     Failed to restore DNS on $($adapter.Name): $_" -ForegroundColor Yellow
        }
    }
} else {
    Write-Host "     Skipped automatic DNS reset (no snapshot found; adjust manually if needed)" -ForegroundColor Gray
}

# 6. Remove process mitigations
Write-Host "[6] Removing process mitigations..." -ForegroundColor Cyan
@("explorer.exe", "powershell.exe", "pwsh.exe", "msiexec.exe") | ForEach-Object {
    try { Set-ProcessMitigation -Name $_ -Remove -ErrorAction SilentlyContinue } catch {}
}
Write-Host "     Process mitigations removed" -ForegroundColor Green

# 7. Remove firewall rules
Write-Host "[7] Removing custom firewall rules..." -ForegroundColor Cyan
$fwRules = @(
    "Block WScript Outbound (x64)", "Block CScript Outbound (x64)",
    "Block WScript Outbound (x86)", "Block CScript Outbound (x86)",
    "Block MSHTA Outbound", "Block Certutil Outbound", "Block BitsAdmin Outbound"
)
foreach ($rule in $fwRules) {
    Remove-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue
}
Write-Host "     Firewall rules removed" -ForegroundColor Green

# 8. Re-enable autorun (if needed)
Write-Host "[8] Re-enabling autorun..." -ForegroundColor Cyan
Remove-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" -Name "NoDriveTypeAutoRun" -ErrorAction SilentlyContinue
Remove-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" -Name "NoAutorun" -ErrorAction SilentlyContinue
Remove-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer" -Name "NoAutoplayfornonVolume" -ErrorAction SilentlyContinue
Write-Host "     Autorun restored" -ForegroundColor Green

# 9. Re-enable WDigest (unlikely to be needed, but included)
Write-Host "[9] Re-enabling WDigest..." -ForegroundColor Cyan
Remove-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -Name "UseLogonCredential" -ErrorAction SilentlyContinue
Write-Host "     WDigest restored to default" -ForegroundColor Green

# 10. Restore WinRM from snapshot
Write-Host "[10] Restoring WinRM..." -ForegroundColor Cyan
$winrmTarget = if ($snapshot -and $snapshot.Services -and $snapshot.Services.WinRM -and $snapshot.Services.WinRM -ne "NotFound") {
    $snapshot.Services.WinRM
} else {
    "Manual"
}
Set-Service -Name WinRM -StartupType $winrmTarget -ErrorAction SilentlyContinue
Remove-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service" -Name "AllowAutoConfig" -ErrorAction SilentlyContinue
Write-Host "      WinRM StartupType set to $winrmTarget" -ForegroundColor Green

# 11. Re-enable Remote Assistance
Write-Host "[11] Re-enabling Remote Assistance..." -ForegroundColor Cyan
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance" -Name "fAllowToGetHelp" -Value 1 -ErrorAction SilentlyContinue
Write-Host "      Remote Assistance enabled" -ForegroundColor Green

# 12. Remove Office macro and DDE restrictions
Write-Host "[12] Removing Office macro and DDE restrictions..." -ForegroundColor Cyan
@("word", "excel", "powerpoint") | ForEach-Object {
    $p = "HKLM:\SOFTWARE\Policies\Microsoft\Office\16.0\$_\security"
    Remove-ItemProperty -Path $p -Name "blockcontentexecutionfrominternet" -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path $p -Name "vbawarnings" -ErrorAction SilentlyContinue
}
Remove-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Office\16.0\Word\Options" -Name "DontUpdateLinks" -ErrorAction SilentlyContinue
Remove-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Office\16.0\Word\Options\WordMail" -Name "DontUpdateLinks" -ErrorAction SilentlyContinue
Remove-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Office\16.0\Excel\Options" -Name "DontUpdateLinks" -ErrorAction SilentlyContinue
Remove-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Office\16.0\Excel\Options" -Name "DDEAllowed" -ErrorAction SilentlyContinue
Remove-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Office\16.0\Excel\Options" -Name "DDECleaned" -ErrorAction SilentlyContinue
Write-Host "      Office macro and DDE defaults restored" -ForegroundColor Green

# 13. Re-enable LLMNR
Write-Host "[13] Re-enabling LLMNR..." -ForegroundColor Cyan
Remove-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Name "EnableMulticast" -ErrorAction SilentlyContinue
Write-Host "      LLMNR enabled" -ForegroundColor Green

# 14. Remove LSA protection (if causing login issues)
Write-Host "[14] Removing LSA Protection..." -ForegroundColor Cyan
Remove-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RunAsPPL" -ErrorAction SilentlyContinue
Write-Host "      LSA Protection removed" -ForegroundColor Green

# 15. Restore WebClient (WebDAV) from snapshot
Write-Host "[15] Restoring WebClient (WebDAV)..." -ForegroundColor Cyan
$webClientTarget = if ($snapshot -and $snapshot.Services -and $snapshot.Services.WebClient -and $snapshot.Services.WebClient -ne "NotFound") {
    $snapshot.Services.WebClient
} else {
    "Manual"
}
Set-Service -Name "WebClient" -StartupType $webClientTarget -ErrorAction SilentlyContinue
Write-Host "      WebClient StartupType set to $webClientTarget" -ForegroundColor Green

Write-Host ""
Write-Host "================================================================" -ForegroundColor Green
Write-Host "  ROLLBACK COMPLETE" -ForegroundColor Green
Write-Host "  Reboot required for all changes to take effect." -ForegroundColor Green
Write-Host "" -ForegroundColor Green
Write-Host "  Items left in place (harmless/beneficial):" -ForegroundColor Gray
Write-Host "    - PowerShell logging (detection value)" -ForegroundColor Gray
Write-Host "    - PowerShell v2 disabled (no legit use)" -ForegroundColor Gray
Write-Host "    - Security audit policies (detection value)" -ForegroundColor Gray
Write-Host "    - SMBv1 disabled (no legit use on Win 11)" -ForegroundColor Gray
Write-Host "    - Windows Update enforcement" -ForegroundColor Gray
Write-Host "    - Event log size increases" -ForegroundColor Gray
Write-Host "    - Mark-of-the-Web preservation (SaveZoneInformation=2)" -ForegroundColor Gray
Write-Host "================================================================" -ForegroundColor Green

exit 0