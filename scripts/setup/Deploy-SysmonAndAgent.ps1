<#
.SYNOPSIS
    Deploys Sysmon with a hardened SOC configuration and configures Windows Advanced Audit Policies
    for Active Directory threat detection (Kerberoasting, Pass-the-Hash, PowerShell logging).
.EXAMPLE
    .\Deploy-SysmonAndAgent.ps1 -SysmonConfigPath .\configs\sysmon\sysmon-config.xml
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$SysmonConfigPath,

    [string]$SysmonBinaryPath = "C:\Tools\Sysmon\Sysmon64.exe",
    [string]$WazuhManagerIP = "10.10.30.10"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Write-Host "[+] Step 1: Validating Sysmon configuration at $SysmonConfigPath..." -ForegroundColor Cyan
if (-not (Test-Path $SysmonConfigPath)) {
    throw "Sysmon configuration file not found: $SysmonConfigPath"
}

if (Test-Path $SysmonBinaryPath) {
    $svc = Get-Service -Name "Sysmon64" -ErrorAction SilentlyContinue
    if ($null -eq $svc) {
        Write-Host "[+] Installing Sysmon64 with hardened config..." -ForegroundColor Green
        & $SysmonBinaryPath -accepteula -i $SysmonConfigPath
    } else {
        Write-Host "[+] Updating existing Sysmon64 configuration..." -ForegroundColor Green
        & $SysmonBinaryPath -c $SysmonConfigPath
    }
} else {
    Write-Warning "Sysmon64.exe not found at $SysmonBinaryPath. Download from https://live.sysinternals.com/Sysmon64.exe and re-run."
}

Write-Host "[+] Step 2: Enabling Windows Advanced Audit Policies for AD & Credential Telemetry..." -ForegroundColor Cyan
$auditSubcategories = @(
    "Kerberos Service Ticket Operations", # Event 4769 (Kerberoasting)
    "Kerberos Authentication Service",    # Event 4768 / 4771
    "Logon",                              # Event 4624 / 4625 (Pass-the-Hash)
    "Special Logon",                      # Event 4672
    "Process Creation",                   # Event 4688
    "Directory Service Access"            # Event 4662 (DCSync)
)

foreach ($sub in $auditSubcategories) {
    auditpol /set /subcategory:"$sub" /success:enable /failure:enable | Out-Null
    Write-Host "    Enabled Success/Failure auditing for: $sub"
}

Write-Host "[+] Step 3: Enabling PowerShell Script Block Logging (Event ID 4104)..." -ForegroundColor Cyan
$psRegPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
if (-not (Test-Path $psRegPath)) {
    New-Item -Path $psRegPath -Force | Out-Null
}
Set-ItemProperty -Path $psRegPath -Name "EnableScriptBlockLogging" -Value 1 -Type DWord

Write-Host "[+] Step 4: Verifying Wazuh Agent connectivity to $WazuhManagerIP:1514..." -ForegroundColor Cyan
$tcpTest = Test-NetConnection -ComputerName $WazuhManagerIP -Port 1514 -WarningAction SilentlyContinue
if ($tcpTest.TcpTestSucceeded) {
    Write-Host "[OK] SIEM Manager reachable on 1514/TCP." -ForegroundColor Green
} else {
    Write-Warning "Could not reach SIEM Manager $WazuhManagerIP on port 1514. Check firewall rules."
}
