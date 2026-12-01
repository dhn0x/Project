<#
.SYNOPSIS
  Uninstall the SuperPower Agent. Removal requires a one-time UNINSTALL CODE generated
  in the Master GUI (Agents -> Decommission) for THIS agent.
.DESCRIPTION
  The agent proves its identity to the Master with its mTLS certificate and asks the
  Master to authorize removal; the Master verifies the code (single-use, scoped,
  expiring), marks the agent decommissioned, and audits it. Fail-closed: if the code
  is wrong or the Master is unreachable, the agent is NOT removed. See docs/34.

  NOTE: a local administrator can always forcibly delete software; this control makes
  unauthorized removal require Master authorization and produces an audit trail.
.EXAMPLE
  .\uninstall-agent.ps1
  # (you will be prompted for the UNINSTALL CODE)
#>
[CmdletBinding()]
param(
    [string]$Code,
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
    $Code = Read-Host "Enter the UNINSTALL CODE from the Master GUI (Agents -> Decommission)"
}
if ([string]::IsNullOrWhiteSpace($Code)) { throw "An UNINSTALL CODE is required." }

$exe = Join-Path $InstallDir "superpower-agent.exe"
if (-not (Test-Path $exe)) { throw "SuperPower Agent not found at $exe." }

# 1. Ask the Master to authorize removal (verifies the code; exit 0 == authorized).
Write-Host "Requesting uninstall authorization from the Master ..."
& $exe uninstall --code $Code
if ($LASTEXITCODE -ne 0) {
    throw "Uninstall NOT authorized. The agent will remain installed."
}

# 2. Authorized -> stop and remove the service.
Write-Host "Authorized. Removing service '$ServiceName' ..."
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Stop-Service $ServiceName -Force -ErrorAction SilentlyContinue
    sc.exe delete $ServiceName | Out-Null
    Start-Sleep -Seconds 2
}

# 3. Remove state (cert/key/config) and binaries.
Write-Host "Removing files ..."
Remove-Item -Recurse -Force $StateDir   -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force $InstallDir -ErrorAction SilentlyContinue

Write-Host "SuperPower Agent uninstalled."
