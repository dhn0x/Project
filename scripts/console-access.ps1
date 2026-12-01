# Make https://superpower.example.com:9443 open the SuperPower console from this office PC.
# Run once per PC in an elevated PowerShell (Run as Administrator).
#  1. hosts entry: superpower.example.com -> office LAN address of the master
#  2. trust the SuperPower CA so the browser shows no certificate warning
param(
    [string]$MasterIP = "192.168.1.100",
    [string]$Name = "superpower.example.com",
    [string]$CA = "$PSScriptRoot\..\pki\out\ca-chain.crt"
)

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { Write-Host "Run this in PowerShell opened with 'Run as Administrator'." -ForegroundColor Red; exit 1 }

# 1. hosts entry (replace an older one for the same name)
$hosts = "$env:windir\System32\drivers\etc\hosts"
$item = Get-Item $hosts -Force
$wasReadOnly = $item.IsReadOnly
try {
    $lines = @(Get-Content $hosts -ErrorAction Stop | Where-Object { $_ -notmatch "\s$([regex]::Escape($Name))(\s|$)" })
    $lines += "$MasterIP  $Name"
    if ($wasReadOnly) { $item.IsReadOnly = $false }   # often set by Docker / other tools
    Set-Content -Path $hosts -Value $lines -Encoding ascii -ErrorAction Stop
    ipconfig /flushdns | Out-Null
    Write-Host "hosts: $Name -> $MasterIP" -ForegroundColor Green
} catch {
    Write-Host "hosts NOT changed: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "  (antivirus/endpoint protection may block hosts edits; add the entry by hand in Notepad as Administrator)" -ForegroundColor Yellow
} finally {
    if ($wasReadOnly) { (Get-Item $hosts -Force).IsReadOnly = $true }
}

# 2. trust the SuperPower CA chain (root + intermediate). Windows PowerShell reads
#    only the first certificate of a PEM file, so split it into blocks first.
if (Test-Path $CA) {
    $pem = Get-Content (Resolve-Path $CA).Path -Raw
    $certs = [regex]::Matches($pem, "-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----") | ForEach-Object {
        $b64 = ($_.Value -replace "-----(BEGIN|END) CERTIFICATE-----", "") -replace "\s", ""
        New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (, [Convert]::FromBase64String($b64))
    }
    foreach ($c in $certs) {
        $store = if ($c.Subject -eq $c.Issuer) { "Root" } else { "CA" }
        $s = New-Object System.Security.Cryptography.X509Certificates.X509Store($store, "LocalMachine")
        $s.Open("ReadWrite"); $s.Add($c); $s.Close()
        Write-Host "trusted ($store): $($c.Subject)" -ForegroundColor Green
    }
} else {
    Write-Host "CA file not found: $CA (copy pki\out\ca-chain.crt from the master)" -ForegroundColor Yellow
}

# 3. check
try {
    $r = Invoke-WebRequest -UseBasicParsing -TimeoutSec 10 "https://${Name}:9443/"
    Write-Host "OK: https://${Name}:9443 answers ($($r.StatusCode)). Restart the browser and open it." -ForegroundColor Green
} catch {
    Write-Host "Check failed: $($_.Exception.Message)" -ForegroundColor Yellow
}
