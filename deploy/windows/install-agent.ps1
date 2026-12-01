<#
.SYNOPSIS
  Install the SuperPower Agent as a Windows service. Enrollment requires a one-time
  INSTALL CODE generated in the Master GUI (Agents -> Enroll).
.DESCRIPTION
  Requires: elevated PowerShell, outbound TCP/443 to the Master. No inbound rules.
  The agent certificate + private key are stored under C:\ProgramData\SuperPower\Agent
  with an ACL restricted to SYSTEM + Administrators. See docs/27 and docs/34.
.EXAMPLE
  .\install-agent.ps1 -Server "https://master.example.com"
  # (you will be prompted for the INSTALL CODE)
.EXAMPLE
  .\install-agent.ps1 -Server "https://master.example.com" -Code "8F3K-Q2TP-77AZ" -Mode desktop
  # -Mode cli (default): commands + live shell. -Mode desktop: also remote desktop.
.NOTES
  Simpler: the Master GUI (Organizations) gives a one-line installer per edition, or a
  setup key for double-clicking superpower-agent.exe.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Server,
    [string]$Code,
    [ValidateSet("cli", "desktop")][string]$Mode = "cli",
    [string]$InstallDir  = "C:\Program Files\SuperPower\Agent",
    [string]$StateDir    = "C:\ProgramData\SuperPower\Agent",
    [string]$ServiceName = "SuperPowerAgent"
)
$ErrorActionPreference = "Stop"

if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
        ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script from an elevated (Administrator) PowerShell."
}

if ([string]::IsNullOrWhiteSpace($Code)) {
    $Code = Read-Host "Enter the INSTALL CODE from the Master GUI (Agents -> Enroll)"
}
if ([string]::IsNullOrWhiteSpace($Code)) { throw "An INSTALL CODE is required." }

Write-Host "Installing SuperPower Agent to $InstallDir ..."
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $StateDir   | Out-Null

# 1. Copy the signed binary (expected next to this script after build).
$exeSrc = Join-Path $PSScriptRoot "superpower-agent.exe"
if (-not (Test-Path $exeSrc)) { $exeSrc = Join-Path $PSScriptRoot "superpower-agent-windows-amd64.exe" }
if (-not (Test-Path $exeSrc)) { throw "superpower-agent.exe not found next to this script." }
$exeDst = Join-Path $InstallDir "superpower-agent.exe"
Copy-Item $exeSrc $exeDst -Force

# 2. Enroll: exchange the INSTALL CODE for an mTLS certificate (code verified by Master).
Write-Host "Enrolling with $Server ..."
& $exeDst enroll --server $Server --code $Code --mode $Mode
if ($LASTEXITCODE -ne 0) { throw "Enrollment failed (exit $LASTEXITCODE). Check the code and server." }

# 3. Lock down the state directory (cert + key) to SYSTEM + Administrators only.
Write-Host "Securing $StateDir ..."
icacls $StateDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null

# 4. Register + start the service (runs the persistent WSS/mTLS connection).
$gatewayUrl = ($Server -replace '^https', 'wss') + "/agent"
$binPath = "`"$exeDst`" run"
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Stop-Service $ServiceName -Force -ErrorAction SilentlyContinue
    sc.exe delete $ServiceName | Out-Null
    Start-Sleep -Seconds 2
}
New-Service -Name $ServiceName -BinaryPathName $binPath -DisplayName "SuperPower Endpoint Agent" `
    -StartupType Automatic -Description "SuperPower Agent - secure outbound site operations agent." | Out-Null
# Recover automatically if the process exits.
sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/5000/restart/5000 | Out-Null
Start-Service $ServiceName

Write-Host "`nDone. Service '$ServiceName' status:"
Get-Service $ServiceName | Format-Table -AutoSize
& $exeDst status
