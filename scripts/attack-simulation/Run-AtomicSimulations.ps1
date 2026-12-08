<#
.SYNOPSIS
    Controlled Atomic Red Team adversary emulation runner for the Home Lab SOC.
    Generates high-signal telemetry for Encoded PowerShell (T1059.001), Kerberoasting (T1558.003),
    Active Directory Discovery (T1087.002), and LSASS Access (T1003.001).
.NOTES
    FOR ISOLATED LAB USE ONLY. Requires -ConfirmLabEnvironment switch.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [switch]$ConfirmLabEnvironment,

    [string]$ExpectedLabDomain = "corp.local"
)

$ErrorActionPreference = "Stop"

# Safety guardrail: prevent accidental execution outside the home lab domain
$currentDomain = (Get-CimInstance Win32_ComputerSystem).Domain
if ($currentDomain -ne $ExpectedLabDomain) {
    throw "SAFETY ABORT: Current domain '$currentDomain' does not match expected lab domain '$ExpectedLabDomain'."
}

Write-Host "=== Home Lab SOC Adversary Emulation Suite ===" -ForegroundColor Yellow
Write-Host "[*] Target Domain: $currentDomain | Timestamp: $(Get-Date -Format o)"

# 1. T1059.001 — Suspicious Encoded PowerShell Execution
Write-Host "`n[1/4] Executing T1059.001: Base64-Encoded PowerShell..." -ForegroundColor Cyan
$benignCommand = 'Write-Output "AtomicRedTeam-SOC-Lab-Telemetry-Check"; whoami /all | Out-Null'
$encodedBytes = [System.Text.Encoding]::Unicode.GetBytes($benignCommand)
$encodedCmd = [Convert]::ToBase64String($encodedBytes)
powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand $encodedCmd
Start-Sleep -Seconds 3

# 2. T1087.002 — Active Directory Domain Discovery
Write-Host "[2/4] Executing T1087.002: Active Directory Reconnaissance..." -ForegroundColor Cyan
nltest.exe /domain_trusts | Out-Null
setspn.exe -T $ExpectedLabDomain -Q */* | Out-Null
Start-Sleep -Seconds 3

# 3. T1558.003 — Kerberoasting (Requesting Service Ticket via .NET KerberosRequestorSecurityToken)
Write-Host "[3/4] Executing T1558.003: Kerberoasting SPN Ticket Request..." -ForegroundColor Cyan
try {
    Add-Type -AssemblyName System.IdentityModel
    $targetSpn = "MSSQLSvc/DC01.corp.local:1433"
    New-Object System.IdentityModel.Tokens.KerberosRequestorSecurityToken -ArgumentList $targetSpn | Out-Null
    Write-Host "    Requested TGS for SPN: $targetSpn (verify Event ID 4769 on DC01)" -ForegroundColor Green
} catch {
    Write-Warning "TGS request returned: $($_.Exception.Message)"
}
Start-Sleep -Seconds 3

# 4. T1003.001 — Atomic Red Team Runner Hook (Invoke-AtomicTest if installed)
Write-Host "[4/4] Checking for Invoke-AtomicRedTeam module..." -ForegroundColor Cyan
if (Get-Module -ListAvailable -Name "invoke-atomicredteam") {
    Import-Module invoke-atomicredteam
    Invoke-AtomicTest T1059.001 -TestNumbers 1
    Invoke-AtomicTest T1558.003 -TestNumbers 1
    Invoke-AtomicTest T1550.002 -TestNumbers 1 -ShowDetailsBrief
} else {
    Write-Host "    Invoke-AtomicRedTeam not installed; standalone native simulations completed." -ForegroundColor Yellow
    Write-Host "    Install via: IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)"
}

Write-Host "`n[+] Simulation complete. Inspect Wazuh Dashboard for rules 100101–100107." -ForegroundColor Green
