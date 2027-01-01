#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Module 11: Print Spooler Hardening
    Mitigates PrintNightmare and related vulnerabilities WITHOUT
    breaking existing printer configurations.

.NOTES
    Deploy via NinjaRMM: Run As System | Timeout: 60s
    No reboot needed. Existing printers unaffected.
    Users will need admin approval to ADD new printers.
#>

$LogDir  = "$env:ProgramData\EndpointHardening"
$LogFile = "$LogDir\printspooler-$(Get-Date -Format 'yyyyMMdd-HHmmss').log"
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
Write-Log "  MODULE 11: Print Spooler Hardening"
Write-Log "  Computer: $env:COMPUTERNAME"
Write-Log "================================================================"

# 1. Restrict Driver Installation to Administrators
Write-Log ""
Write-Log "--- Restrict Driver Installation ---"
$ppPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint"
Set-Reg $ppPath "RestrictDriverInstallationToAdministrators" 1 "DWord" "Printer drivers: Admin only install"
Set-Reg $ppPath "NoWarningNoElevationOnInstall" 0 "DWord" "New printer connection: Require elevation"
Set-Reg $ppPath "UpdatePromptSettings" 0 "DWord" "Driver update: Require elevation"
Write-Log "Driver installation restricted to admins" "SUCCESS"

# 2. Disable Remote Print Spooler (Inbound)
Write-Log ""
Write-Log "--- Disable Remote Print Spooler ---"
$printPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers"
Set-Reg $printPath "RegisterSpoolerRemoteRpcEndPoint" 2 "DWord" "Spooler: Deny remote RPC connections"
Set-Reg $printPath "DisableHTTPPrinting" 1 "DWord" "Disable HTTP printing"
Set-Reg $printPath "DisableWebPnPDownload" 1 "DWord" "Disable web PnP driver download"
Write-Log "Remote Print Spooler access disabled" "SUCCESS"

# 3. Package Point and Print
Write-Log ""
Write-Log "--- Package Point and Print ---"
Set-Reg $ppPath "PackagePointAndPrintOnly" 1 "DWord" "Point and Print: Package drivers only"
Write-Log "Package Point and Print enforced" "SUCCESS"

# 4. Print Spooler Service Hardening
Write-Log ""
Write-Log "--- Spooler Service Settings ---"
Set-Reg $printPath "CopyFilesPolicy" 1 "DWord" "Copy Files policy: Restricted"
Set-Reg "HKLM:\SYSTEM\CurrentControlSet\Control\Print" "RedirectionGuard" 1 "DWord" "Print Redirection Guard: Enabled"
Write-Log "Spooler service hardened" "SUCCESS"

Write-Log ""
Write-Log "================================================================"
Write-Log "  Print Spooler Hardening complete."
Write-Log "  ROLLBACK:"
Write-Log "    Remove-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' -Recurse -Force"
Write-Log "    Remove-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers' -Name 'RegisterSpoolerRemoteRpcEndPoint'"
Write-Log "================================================================"

if ($script:ErrorCount -gt 0) { exit 1 } else { exit 0 }