package main

import (
	"io"
	"net/http"
	"strings"
)

// Windows install: the operator pastes a one-liner into an elevated PowerShell.
// It pins the master's public key (PowerShell 5.1 cannot trust our private CA
// yet), fetches the generated script below, which downloads the agent and runs
// `superpower-agent.exe install` with the chosen edition.

// spkiPrefixP256 is the DER SubjectPublicKeyInfo header of an ECDSA P-256 key.
// .NET's GetPublicKey() returns only the 65-byte point; header + point hashed
// with SHA-256 gives the same value as curl's --pinnedpubkey.
const spkiPrefixP256 = "0x30,0x59,0x30,0x13,0x06,0x07,0x2a,0x86,0x48,0xce,0x3d,0x02,0x01,0x06,0x08,0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07,0x03,0x42,0x00"

// psPinCallback makes PowerShell accept only the master's pinned key. The check
// is compiled C#: Windows PowerShell 5.1 cannot run a script-block callback on
// the network thread ("There is no Runspace available").
func psPinCallback(pin string) string {
	cs := "using System;using System.Net;using System.Net.Security;using System.Security.Cryptography;" +
		"using System.Security.Cryptography.X509Certificates;public static class SuperPowerPin{static string P;" +
		"static bool Check(object s,X509Certificate c,X509Chain ch,SslPolicyErrors e){if(c==null)return false;" +
		"byte[] h=new byte[]{" + spkiPrefixP256 + "};byte[] k=c.GetPublicKey();byte[] a=new byte[h.Length+k.Length];" +
		"Buffer.BlockCopy(h,0,a,0,h.Length);Buffer.BlockCopy(k,0,a,h.Length,k.Length);" +
		"using(var d=SHA256.Create()){return Convert.ToBase64String(d.ComputeHash(a))==P;}}" +
		"public static void Use(string p){P=p;ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;" +
		"ServicePointManager.ServerCertificateValidationCallback=Check;}}"
	return "if(-not('SuperPowerPin' -as [type])){Add-Type -TypeDefinition '" + cs + "'};[SuperPowerPin]::Use('" +
		strings.TrimPrefix(pin, "sha256//") + "')"
}

func validMode(m string) bool { return m == "cli" || m == "desktop" }

// installWindows returns the per-org PowerShell installer (?mode=cli|desktop).
func (s *apiServer) installWindows(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	group, ok := s.installGroup(w, r, token)
	if !ok {
		return
	}
	mode := r.URL.Query().Get("mode")
	if mode == "" {
		mode = "cli"
	}
	if !validMode(mode) {
		http.Error(w, "# mode must be cli or desktop", http.StatusBadRequest)
		return
	}
	script := strings.NewReplacer("__SERVERS__", "'"+masterList(s.endpointsForReq(r), "','")+"'", "__TOKEN__", token, "__PIN__", s.apiPin,
		"__MODE__", mode, "__GROUP__", group, "__PINCALLBACK__", psPinCallback(s.apiPin),
		"__SELF__", "https://"+r.Host+r.URL.RequestURI(), "__CURLARGS__", "-fsSLk --pinnedpubkey "+s.apiPin).Replace(windowsInstallTemplate)
	if r.URL.Query().Get("inspection") == "1" {
		var err error
		if script, err = s.inspectionScriptWindows(script, r); err != nil {
			http.Error(w, "# "+err.Error(), http.StatusConflict)
			return
		}
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, script)
}

const windowsInstallTemplate = `# SuperPower Agent installer for Windows (auto-generated for one organization and group).
# Edition: __MODE__  (cli = commands + live shell; desktop = CLI + Remote Desktop)
$ErrorActionPreference = 'Stop'
$Servers = @(__SERVERS__)  # the master's addresses (office LAN, public): the first that answers is used
$Token  = '__TOKEN__'
$Pin    = '__PIN__'
$Mode   = '__MODE__'
$Group  = '__GROUP__'
# Every request is pinned to the master's public key (this host does not trust the SuperPower CA yet).
__PINCALLBACK__

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    # Not elevated: fetch this same installer again in an Administrator PowerShell (Windows asks to approve).
    Write-Host 'Administrator rights are needed: approve the Windows prompt; the install continues in the new window.'
    $c = "iex (curl.exe __CURLARGS__ '__SELF__' | Out-String)"
    $e = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($c))
    try { Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -NoExit -EncodedCommand $e" }
    catch { throw 'Not installed: the administrator prompt was declined. Run this in an elevated (Administrator) PowerShell.' }
    return
}
Write-Host '[1/3] Checking connectivity to the SuperPower master ...'
$Server = $null
foreach ($s in $Servers) {
    try { Invoke-RestMethod "$s/healthz" -TimeoutSec 8 | Out-Null; $Server = $s; break } catch {}
}
if (-not $Server) { throw "Cannot reach the master at: $($Servers -join ', ')" }
Write-Host "      OK ($Server)."
Write-Host '[2/3] Downloading the agent ...'
$exe = Join-Path $env:TEMP 'superpower-agent-setup.exe'
Invoke-WebRequest "$Server/download/superpower-agent-windows-amd64.exe" -OutFile $exe -UseBasicParsing
Write-Host "[3/3] Installing the $Mode edition ..."
& $exe install --server $Server --code $Token --pin $Pin --mode $Mode --group $Group
$code = $LASTEXITCODE
Remove-Item $exe -Force -ErrorAction SilentlyContinue
[Net.ServicePointManager]::ServerCertificateValidationCallback = $null
if ($code -ne 0) { throw "Install failed (exit $code)." }
Write-Host ''
& 'C:\Program Files\SuperPower\Agent\superpower-agent.exe' status
`
