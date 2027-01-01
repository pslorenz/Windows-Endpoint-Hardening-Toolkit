#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Module 9: Network Protocol Hardening
    Disables legacy and dangerous network protocols that attackers abuse
    for name resolution poisoning, credential interception, and enumeration.

.DESCRIPTION
    Disables NetBIOS over TCP/IP, WPAD, anonymous SAM enumeration, mDNS,
    and reinforces LLMNR disable, SMB signing/encryption, and NTLMv2.

.NOTES
    Deploy via NinjaRMM: Run As System | Timeout: 60s
    WARNING: SMB signing, EncryptData, and LmCompatibilityLevel = 5 can
    break older NAS devices, Linux Samba shares, and scan-to-folder MFPs.
    No reboot needed for most settings. NetBIOS change may need reboot.
#>

$LogDir  = "$env:ProgramData\EndpointHardening"
$LogFile = "$LogDir\network-protocol-$(Get-Date -Format 'yyyyMMdd-HHmmss').log"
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
Write-Log "  MODULE 9: Network Protocol Hardening"
Write-Log "  Computer: $env:COMPUTERNAME"
Write-Log "================================================================"

# ============================================================================
# 1. DISABLE NETBIOS OVER TCP/IP (CIM instead of deprecated WMI)
# ============================================================================
Write-Log ""
Write-Log "--- Disable NetBIOS over TCP/IP ---"
try {
    $adapters = Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" -ErrorAction Stop
    foreach ($adapter in $adapters) {
        $result = Invoke-CimMethod -InputObject $adapter -MethodName SetTcpipNetbios -Arguments @{ TcpipNetbiosOptions = 2 } -ErrorAction Stop
        if ($result.ReturnValue -eq 0) {
            Write-Log "  Disabled on: $($adapter.Description)"
        } else {
            Write-Log "  Warning on $($adapter.Description): return code $($result.ReturnValue)" "WARN"
        }
    }
    $netbtPath = "HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters"
    Set-Reg $netbtPath "NodeType" 2 "DWord" "NetBIOS NodeType: P-node (no broadcast)"

    Set-Service -Name "lmhosts" -StartupType Disabled -ErrorAction SilentlyContinue
    Write-Log "  LMHosts service: Disabled"
    Write-Log "NetBIOS disabled" "SUCCESS"
} catch { Write-Log "NetBIOS disable failed: $_" "ERROR" }

# ============================================================================
# 2. DISABLE WPAD (Web Proxy Auto-Discovery)
# ============================================================================
Write-Log ""
Write-Log "--- Disable WPAD ---"

try {
    Set-Service -Name "WinHttpAutoProxySvc" -StartupType Disabled -ErrorAction SilentlyContinue
    Stop-Service -Name "WinHttpAutoProxySvc" -Force -ErrorAction SilentlyContinue
    Write-Log "  WinHTTP Auto-Proxy service: Disabled"
} catch { Write-Log "  WinHTTP service disable: $_" "WARN" }

# Machine-level WinHTTP/WPAD & loaded user hives (works properly under SYSTEM)
Set-Reg "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings" "ProxySettingsPerUser" 0 "DWord" "Machine-wide proxy settings enforced"
Set-Reg "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Wpad" "WpadOverride" 1 "DWord" "HKLM WPAD override: Disabled"

$userSids = Get-ChildItem -Path "Registry::HKEY_USERS" -ErrorAction SilentlyContinue |
    Where-Object { $_.PSChildName -match "^S-1-5-21-" -or $_.PSChildName -eq ".DEFAULT" }
foreach ($sid in $userSids) {
    $base = "Registry::HKEY_USERS\$($sid.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    Set-Reg "$base\Wpad" "WpadOverride" 1 "DWord" ""
    Set-Reg $base "AutoDetect" 0 "DWord" ""
}
Write-Log "  WPAD/AutoDetect disabled in HKLM and $($userSids.Count) user hive(s)"

# Block WPAD DNS resolution in hosts file (guard empty USERDNSDOMAIN on workgroups)
try {
    $hostsFile    = "$env:SystemRoot\System32\drivers\etc\hosts"
    $hostsContent = Get-Content $hostsFile -ErrorAction SilentlyContinue
    $linesToAdd   = @()
    if ($hostsContent -notmatch "^\s*0\.0\.0\.0\s+wpad\s*$") {
        $linesToAdd += "0.0.0.0 wpad"
    }
    if ($env:USERDNSDOMAIN -and ($hostsContent -notmatch "^\s*0\.0\.0\.0\s+wpad\.$([regex]::Escape($env:USERDNSDOMAIN))\s*$")) {
        $linesToAdd += "0.0.0.0 wpad.$($env:USERDNSDOMAIN)"
    }
    if ($linesToAdd.Count -gt 0) {
        Add-Content -Path $hostsFile -Value ("`n# Block WPAD - added by endpoint hardening`n" + ($linesToAdd -join "`n")) -ErrorAction Stop
        Write-Log "  WPAD blocked in hosts file: $($linesToAdd -join ', ')"
    } else {
        Write-Log "  WPAD already blocked in hosts file"
    }
} catch { Write-Log "  Hosts file update: $_" "WARN" }

Write-Log "WPAD disabled" "SUCCESS"

# ============================================================================
# 3. RESTRICT ANONYMOUS SAM ENUMERATION
# ============================================================================
Write-Log ""
Write-Log "--- Restrict Anonymous Enumeration ---"
$lsaPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
Set-Reg $lsaPath "RestrictAnonymous" 1 "DWord" "Restrict anonymous access to named pipes/shares"
Set-Reg $lsaPath "RestrictAnonymousSAM" 1 "DWord" "Restrict anonymous SAM enumeration"
Set-Reg $lsaPath "EveryoneIncludesAnonymous" 0 "DWord" "Exclude anonymous from Everyone group"
Set-Reg $lsaPath "LimitBlankPasswordUse" 1 "DWord" "Block remote logon with blank passwords"
Set-Reg $lsaPath "RestrictRemoteSAM" "O:BAG:BAD:(A;;RC;;;BA)" "String" "Restrict remote SAM queries to admins only"
Set-Reg "HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters" "RestrictNullSessAccess" 1 "DWord" "Restrict null session share access"
Write-Log "Anonymous enumeration restricted" "SUCCESS"

# ============================================================================
# 4. REINFORCE LLMNR DISABLE + DISABLE mDNS
# ============================================================================
Write-Log ""
Write-Log "--- LLMNR and mDNS ---"
Set-Reg "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" "EnableMulticast" 0 "DWord" "LLMNR: Disabled"
Set-Reg "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters" "EnableMDNS" 0 "DWord" "mDNS: Disabled"
Write-Log "LLMNR and mDNS disabled" "SUCCESS"

# ============================================================================
# 5. SMB HARDENING
# ============================================================================
Write-Log ""
Write-Log "--- SMB Hardening ---"
$smbServerPath = "HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters"
$smbClientPath = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters"

Set-Reg $smbServerPath "RequireSecuritySignature" 1 "DWord" "SMB Server: Require signing"
Set-Reg $smbServerPath "EnableSecuritySignature" 1 "DWord" "SMB Server: Enable signing"
Set-Reg $smbClientPath "RequireSecuritySignature" 1 "DWord" "SMB Client: Require signing"
Set-Reg $smbClientPath "EnableSecuritySignature" 1 "DWord" "SMB Client: Enable signing"
Set-Reg $smbServerPath "DisableCompression" 1 "DWord" "SMB compression: Disabled (CVE-2020-0796)"

try {
    Set-SmbServerConfiguration -EncryptData $true -Force -ErrorAction Stop
    Write-Log "  SMB encryption: Enabled"
} catch { Write-Log "  SMB encryption failed: $_" "WARN" }

Write-Log "SMB hardening complete" "SUCCESS"
Write-Log "  NOTE: May break older NAS devices, Samba shares, or scan-to-folder printers."

# ============================================================================
# 6. NTLMv2 ENFORCEMENT
# ============================================================================
Write-Log ""
Write-Log "--- NTLMv2 Enforcement ---"
Set-Reg $lsaPath "LmCompatibilityLevel" 5 "DWord" "NTLM: Send NTLMv2 only, refuse LM and NTLM"
Set-Reg $lsaPath "NoLMHash" 1 "DWord" "Do not store LAN Manager hash"
Write-Log "NTLMv2 enforced, LM/NTLMv1 refused" "SUCCESS"

Write-Log ""
Write-Log "================================================================"
Write-Log "  Network Protocol Hardening complete."
Write-Log "  ROLLBACK (per section):"
Write-Log '  NetBIOS:     Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" | Invoke-CimMethod -MethodName SetTcpipNetbios -Arguments @{ TcpipNetbiosOptions = 0 }'
Write-Log "  WPAD:        Set-Service WinHttpAutoProxySvc -StartupType Manual"
Write-Log "  SAM:         Set RestrictAnonymous/RestrictAnonymousSAM to 0"
Write-Log "  SMB signing: Set RequireSecuritySignature to 0 (both paths)"
Write-Log "  NTLM:        Set LmCompatibilityLevel to 3"
Write-Log "================================================================"

if ($script:ErrorCount -gt 0) { exit 1 } else { exit 0 }