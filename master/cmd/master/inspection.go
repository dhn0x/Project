package main

import (
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"superpower/master/shared/seclink"
)

// Installers for networks with SSL deep inspection (?inspection=1). There the
// firewall re-signs TLS, so the usual key pin cannot match; instead:
//   - everything is fetched from the link host, whose certificate is publicly
//     trusted (the firewall accepts it and re-signs it with the customer's CA,
//     which the customer's machines trust);
//   - the agent binary is checked against the SHA-256 baked into the script;
//   - enrollment checks that the master's reply is signed by the link key whose
//     fingerprint is in the script (--link-pin).
// Options: &proxy=http://host:port, &privacy=visible|encrypted.

var proxyRE = regexp.MustCompile(`^https?://[A-Za-z0-9.\-]+(:[0-9]{1,5})?/?$`)

// inspectionOpts reads and validates the installer options.
func (s *apiServer) inspectionOpts(r *http.Request) (base, proxy, privacy string, err error) {
	if s.linkURL == "" {
		return "", "", "", errors.New("this master has no inspection-compatible address yet (start it with --link-host and a public certificate)")
	}
	u, _ := url.Parse(s.linkURL)
	base = "https://" + u.Host
	q := r.URL.Query()
	if proxy = q.Get("proxy"); proxy != "" && !proxyRE.MatchString(proxy) {
		return "", "", "", errors.New("proxy must look like http://proxy.example:8080")
	}
	privacy = q.Get("privacy")
	if privacy == "" {
		privacy = seclink.ModeVisible
	}
	if privacy != seclink.ModeVisible && privacy != seclink.ModeEncrypted {
		return "", "", "", errors.New("privacy must be visible or encrypted")
	}
	return base, proxy, privacy, nil
}

// inspectionScript turns the generated Linux/macOS installer into the inspection variant.
func (s *apiServer) inspectionScript(script string, r *http.Request) (string, error) {
	base, proxy, privacy, err := s.inspectionOpts(r)
	if err != nil {
		return "", err
	}
	_, offers := latestBuilds()
	var sums []string
	for _, osName := range []string{"linux", "darwin"} {
		for arch, b := range offers[osName].Builds {
			sums = append(sums, `  superpower-agent-`+osName+`-`+arch+`) WANT="`+b.SHA256+`" ;;`)
		}
	}
	curlProxy := ""
	if proxy != "" {
		curlProxy = " --proxy '" + proxy + "'"
	}
	agentOpts := " --inspection --link-pin '" + seclink.Fingerprint(s.linkKey.Public()) + "' --privacy " + privacy
	if proxy != "" {
		agentOpts += " --proxy '" + proxy + "'"
	}
	rep := []struct{ old, new string }{
		{`# Every download is pinned to the master's public key: -k only skips the CA check
# (this host does not trust the SuperPower CA yet); a different key aborts the transfer.
PIN="` + s.apiPin + `"
fetch() { curl -fsS -k --pinnedpubkey "$PIN" "$@"; }`,
			`# SSL deep inspection: downloads use this host's trusted CAs (the customer's
# inspection CA); the agent binary is checked against its SHA-256 and the
# enrollment reply against the master's link key fingerprint.
fetch() { curl -fsS` + curlProxy + ` "$@"; }`},
		{`echo "[2/4] Downloading agent ($ARCH_BIN) ..."
TMP="$(mktemp)"
fetch -L "$SERVER/download/$ARCH_BIN" -o "$TMP"`,
			`echo "[2/4] Downloading agent ($ARCH_BIN) ..."
TMP="$(mktemp)"
fetch -L "$SERVER/download/$ARCH_BIN" -o "$TMP"
WANT=""
case "$ARCH_BIN" in
` + strings.Join(sums, "\n") + `
esac
GOT="$( (sha256sum "$TMP" 2>/dev/null || shasum -a 256 "$TMP") | cut -d' ' -f1)"
if [ -z "$WANT" ] || [ "$GOT" != "$WANT" ]; then
  echo "ERROR: the downloaded agent does not match its checksum (altered on the way?). Aborting." >&2
  rm -f "$TMP"; exit 1
fi`},
		{`fetch "$SERVER/ca-chain.crt" -o "$STATE_DIR/master-ca.crt"
`, ``},
		{`--ca-file "$STATE_DIR/master-ca.crt" --mode cli`, agentOpts[1:] + ` --mode cli`},
	}
	for _, x := range rep {
		if !strings.Contains(script, x.old) {
			return "", errors.New("installer template changed; cannot build the inspection variant")
		}
		script = strings.Replace(script, x.old, x.new, 1)
	}
	script = strings.Replace(script, `SERVERS="`, `SERVERS="`+base+`" # inspection-compatible address; was: "`, 1)
	if i := strings.Index(script, "# Just run it:"); i >= 0 { // the header shows the pinned one-liner: not this one
		if j := strings.Index(script[i:], "\n"); j > 0 {
			script = script[:i] + "# SSL-inspection variant: fetched with this host's trusted CAs; see the Deploy page." + script[i+j:]
		}
	}
	return script, nil
}

// inspectionScriptWindows does the same for the PowerShell installer.
func (s *apiServer) inspectionScriptWindows(script string, r *http.Request) (string, error) {
	base, proxy, privacy, err := s.inspectionOpts(r)
	if err != nil {
		return "", err
	}
	_, offers := latestBuilds()
	want := offers["windows"].Builds["amd64"].SHA256
	if want == "" {
		return "", errors.New("no Windows agent build on this master")
	}
	extra := " --inspection --link-pin '" + seclink.Fingerprint(s.linkKey.Public()) + "' --privacy " + privacy
	iwrProxy := ""
	if proxy != "" {
		extra += " --proxy '" + proxy + "'"
		iwrProxy = " -Proxy '" + proxy + "'"
	}
	rep := []struct{ old, new string }{
		{`# Every request is pinned to the master's public key (this host does not trust the SuperPower CA yet).
` + psPinCallback(s.apiPin), `# SSL deep inspection: Windows' trusted CAs (incl. the customer's inspection CA) apply;
# the agent is checked against its SHA-256, enrollment against the master's link key.
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12`},
		{`try { Invoke-RestMethod "$s/healthz" -TimeoutSec 8 | Out-Null; $Server = $s; break } catch {}`,
			`try { Invoke-RestMethod "$s/healthz" -TimeoutSec 8` + iwrProxy + ` | Out-Null; $Server = $s; break } catch {}`},
		{`Invoke-WebRequest "$Server/download/superpower-agent-windows-amd64.exe" -OutFile $exe -UseBasicParsing`,
			`Invoke-WebRequest "$Server/download/superpower-agent-windows-amd64.exe" -OutFile $exe -UseBasicParsing` + iwrProxy + `
if ((Get-FileHash $exe -Algorithm SHA256).Hash -ne '` + strings.ToUpper(want) + `') {
    Remove-Item $exe -Force; throw 'The downloaded agent does not match its checksum (altered on the way?). Aborting.'
}`},
		{`& $exe install --server $Server --code $Token --pin $Pin --mode $Mode --group $Group`,
			`& $exe install --server $Server --code $Token --mode $Mode --group $Group` + extra},
	}
	// The self-elevation re-fetch: this host presents the public certificate (no pin).
	curlArgs := "-fsSL"
	if proxy != "" {
		curlArgs += " --proxy " + proxy
	}
	rep = append(rep, struct{ old, new string }{"curl.exe -fsSLk --pinnedpubkey " + s.apiPin + " ", "curl.exe " + curlArgs + " "})
	for _, x := range rep {
		if !strings.Contains(script, x.old) {
			return "", errors.New("installer template changed; cannot build the inspection variant")
		}
		script = strings.Replace(script, x.old, x.new, 1)
	}
	script = strings.Replace(script, `$Servers = @(`, `$Servers = @('`+base+`') # inspection-compatible address; was: @(`, 1)
	return script, nil
}
