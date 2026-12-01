// Package enroll implements the one-time-CODE -> certificate exchange that turns
// a freshly installed SuperPower Agent into an authenticated member of the fleet.
//
// The operator generates an enrollment CODE in the Master GUI; the installer
// passes it here. We generate a keypair locally (the private key never leaves the
// host), send a CSR + the code to the master, and store the issued mTLS client
// certificate. See docs/08-enrollment.md and docs/34-install-uninstall-codes.md.
package enroll

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"superpower/agent/internal/config"
	"superpower/master/shared"
	"superpower/master/shared/seclink"
)

type enrollRequest struct {
	Code         string   `json:"code"` // the one-time enrollment code from the Master GUI
	CSR          string   `json:"csr"`  // PEM
	Hostname     string   `json:"hostname"`
	OS           string   `json:"os"`
	AgentVersion string   `json:"agent_version"`
	Capabilities []string `json:"capabilities"`
	Group        string   `json:"group,omitempty"`
}

type enrollResponse struct {
	AgentID     string            `json:"agent_id"`
	CustomerID  string            `json:"customer_id"`
	SiteID      string            `json:"site_id"`
	Certificate string            `json:"certificate"` // PEM
	CAChain     string            `json:"ca_chain"`    // PEM
	GatewayURL  string            `json:"gateway_url"`
	Endpoints   []shared.Endpoint `json:"endpoints"` // every master address, preferred first
	LinkKey     string            `json:"link_key"`  // master link signing key (PEM): pinned for SSL-inspection mode
	LinkURL     string            `json:"link_url"`
}

// Options are the optional enrollment settings.
type Options struct {
	CAFile   string   // PEM CA chain that verifies the master (private CA)
	Pin      string   // or: "sha256//<base64>" pin of the master's public key (curl style)
	Features []string // install-time features: "desktop" (Windows) on top of the shell
	Group    string   // organization group to join (the Deploy page's choice); empty = Default
	// Inspection: the network decrypts TLS (SSL deep inspection). The TLS hop
	// then trusts the system store (the customer's inspection CA) and the reply
	// must be signed by the master link key whose fingerprint is LinkPin (from
	// the install command, which comes from the console, not over this network).
	Inspection bool
	LinkPin    string
	Privacy    string // visible (default) or encrypted
	Proxy      string // http://host:port, else HTTPS_PROXY
	TrustCA    string // extra CA file for the inspection hop
}

// Run performs enrollment against masterURL using code. On success it writes the
// certificate, key, CA chain, and config.json into the agent state dir.
func Run(masterURL, code string, opt Options) error {
	masterURL = strings.TrimRight(masterURL, "/")
	if code == "" {
		return fmt.Errorf("enrollment code is required (get one from the Master GUI → Agents → Enroll)")
	}

	host, _ := os.Hostname()

	// 1. Generate an ECDSA P-256 keypair locally. The private key never leaves here.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate key: %w", err)
	}

	// 2. Build a CSR. The master sets the authoritative subject (agent_id/customer/
	//    site) when it signs; this subject is only a placeholder.
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "superpower-agent-enroll", Organization: []string{"SuperPower"}},
	}, key)
	if err != nil {
		return fmt.Errorf("create CSR: %w", err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})

	// 3. Send the code + CSR to the master's enrollment endpoint (server-auth TLS).
	reqBody, _ := json.Marshal(enrollRequest{
		Code:         code,
		CSR:          string(csrPEM),
		Hostname:     host,
		OS:           runtime.GOOS,
		AgentVersion: config.Version,
		Capabilities: config.AdvertisedCapabilities(&config.AgentConfig{Features: opt.Features}),
		Group:        opt.Group,
	})

	client := &http.Client{Timeout: 30 * time.Second}
	proxy := http.ProxyFromEnvironment
	if opt.Proxy != "" {
		u, err := url.Parse(opt.Proxy)
		if err != nil || u.Host == "" {
			return fmt.Errorf("--proxy %q is not a URL like http://proxy:8080", opt.Proxy)
		}
		proxy = http.ProxyURL(u)
	}
	if opt.Inspection {
		if opt.LinkPin == "" {
			return fmt.Errorf("--inspection needs --link-pin (from the install command on the Deploy page)")
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if opt.TrustCA != "" {
			b, err := os.ReadFile(opt.TrustCA)
			if err != nil {
				return fmt.Errorf("read --trust-ca: %w", err)
			}
			pool.AppendCertsFromPEM(b)
		}
		client.Transport = &http.Transport{Proxy: proxy, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}}
	} else if opt.Pin != "" {
		client.Transport = &http.Transport{Proxy: proxy, TLSClientConfig: PinnedTLS(opt.Pin)}
	} else if caFile := opt.CAFile; caFile != "" {
		// Trust only the given CA chain (the master's private CA), not system roots.
		caPEM, err := os.ReadFile(caFile)
		if err != nil {
			return fmt.Errorf("read --ca-file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return fmt.Errorf("--ca-file %s contains no certificates", caFile)
		}
		client.Transport = &http.Transport{Proxy: proxy, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}}
	}
	// The installers may pass several addresses (office LAN, public), comma-separated:
	// enroll through the first one that answers.
	if strings.Contains(masterURL, ",") {
		if masterURL, err = firstReachable(client, masterURL); err != nil {
			return err
		}
	}
	resp, err := client.Post(masterURL+"/api/v1/enroll", "application/json", bytes.NewReader(reqBody))
	if err != nil {
		return fmt.Errorf("contact master at %s: %w", masterURL, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("enrollment rejected (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var er enrollResponse
	if err := json.Unmarshal(body, &er); err != nil {
		return fmt.Errorf("parse enrollment response: %w", err)
	}
	if opt.Inspection {
		// Through an inspecting firewall TLS proves nothing: the reply must be
		// signed by the master link key we were told to expect.
		blk, _ := pem.Decode([]byte(er.LinkKey))
		if blk == nil {
			return fmt.Errorf("the master did not send its link key (master too old for --inspection?)")
		}
		pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
		if err != nil {
			return fmt.Errorf("master link key: %w", err)
		}
		if !seclink.SameFingerprint(seclink.Fingerprint(pub), opt.LinkPin) {
			return fmt.Errorf("the master's link key %s does not match --link-pin: not our master, refusing to enroll", seclink.Fingerprint(pub))
		}
		sig, err := base64.StdEncoding.DecodeString(resp.Header.Get("X-SuperPower-Link-Sig"))
		if err != nil || seclink.Verify(pub, body, sig) != nil {
			return fmt.Errorf("the enrollment reply is not signed by the master (altered on the way?): refusing to enroll")
		}
		if er.LinkURL == "" {
			return fmt.Errorf("the master has no inspection-compatible address (start it with --link-host)")
		}
	}
	if er.AgentID == "" || er.Certificate == "" {
		return fmt.Errorf("master returned an incomplete enrollment response")
	}

	// 4. Persist identity. Private key is marshalled to PKCS#8 and written 0600;
	//    the installer further restricts the ACL to SYSTEM/Administrators.
	if err := os.MkdirAll(config.StateDir(), 0o700); err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(config.KeyPath(), keyPEM, 0o600); err != nil {
		return fmt.Errorf("write key: %w", err)
	}
	if err := os.WriteFile(config.CertPath(), []byte(er.Certificate), 0o600); err != nil {
		return fmt.Errorf("write cert: %w", err)
	}
	if err := os.WriteFile(config.CAPath(), []byte(er.CAChain), 0o644); err != nil {
		return fmt.Errorf("write ca chain: %w", err)
	}

	gw := er.GatewayURL
	if gw == "" {
		gw = strings.Replace(masterURL, "https", "wss", 1) + "/agent"
	}
	cfg := &config.AgentConfig{
		AgentID: er.AgentID, SiteID: er.SiteID, CustomerID: er.CustomerID,
		MasterURL: masterURL, GatewayURL: gw, Endpoints: er.Endpoints, Hostname: host,
		OS: runtime.GOOS, Version: config.Version, Features: opt.Features,
		LinkKey: er.LinkKey, LinkURL: er.LinkURL, Proxy: opt.Proxy, TrustCA: opt.TrustCA, LinkPrivacy: opt.Privacy,
	}
	// Universal / inspection installs stay automatic: direct where the SuperPower
	// certificate gets through (office LAN), else the encrypted link.
	if cfg.LinkPrivacy == "" {
		cfg.LinkPrivacy = "encrypted"
	}
	if err := cfg.Save(); err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	return nil
}

// firstReachable returns the first of the comma-separated master URLs whose
// /healthz answers through client (so the pin or CA check applies too).
func firstReachable(client *http.Client, list string) (string, error) {
	var tried []string
	for _, u := range strings.Split(list, ",") {
		u = strings.TrimRight(strings.TrimSpace(u), "/")
		if u == "" {
			continue
		}
		tried = append(tried, u)
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u+"/healthz", nil)
		resp, err := client.Do(req)
		if err == nil {
			resp.Body.Close()
		}
		cancel()
		if err == nil && resp.StatusCode == http.StatusOK {
			return u, nil
		}
	}
	return "", fmt.Errorf("cannot reach the master at %s", strings.Join(tried, " or "))
}

// PinnedTLS trusts exactly one server public key, given as a curl-style
// "sha256//<base64 of SHA-256(SubjectPublicKeyInfo)>" pin. The installers use
// it before the host trusts the SuperPower CA.
func PinnedTLS(pin string) *tls.Config {
	want := strings.TrimPrefix(strings.TrimSpace(pin), "sha256//")
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // replaced by the key pin check below
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return fmt.Errorf("master sent no certificate")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if base64.StdEncoding.EncodeToString(sum[:]) != want {
				return fmt.Errorf("master key does not match the pin; refusing to enroll")
			}
			return nil
		},
	}
}
