package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"superpower/master/internal/ca"
)

const (
	apiCertTTL     = 397 * 24 * time.Hour // browser maximum for server certificates
	apiCertRenewal = 30 * 24 * time.Hour
)

// apiHosts returns the names the HTTPS certificate must cover: localhost, this
// machine's hostname, every non-loopback IPv4 address, and any extra names.
func apiHosts(extra string) []string {
	set := map[string]bool{"localhost": true, "127.0.0.1": true}
	if h, err := os.Hostname(); err == nil && h != "" {
		set[strings.ToLower(h)] = true
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil && !ipn.IP.IsLoopback() && !ipn.IP.IsLinkLocalUnicast() {
				set[ipn.IP.String()] = true
			}
		}
	}
	for _, e := range strings.Split(extra, ",") {
		if e = strings.TrimSpace(e); e != "" {
			set[strings.ToLower(e)] = true
		}
	}
	hosts := make([]string, 0, len(set))
	for h := range set {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	return hosts
}

// loadOrIssueAPICert returns the HTTPS certificate for the API/GUI listener and the
// curl public-key pin ("sha256//<base64>") of its key. The key is created once and
// reused, so the pin baked into installer one-liners survives certificate renewal.
// The certificate is reissued when missing, near expiry, or not covering every host.
func loadOrIssueAPICert(signer *ca.CA, pkiDir string, hosts []string) (tls.Certificate, string, error) {
	keyPath, certPath := pkiDir+"/api.key", pkiDir+"/api.crt"

	var key *ecdsa.PrivateKey
	if b, err := os.ReadFile(keyPath); err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil {
			return tls.Certificate{}, "", fmt.Errorf("%s: no PEM block", keyPath)
		}
		k, err := x509.ParseECPrivateKey(blk.Bytes)
		if err != nil {
			return tls.Certificate{}, "", fmt.Errorf("%s: %w", keyPath, err)
		}
		key = k
	} else {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return tls.Certificate{}, "", err
		}
		der, _ := x509.MarshalECPrivateKey(k)
		if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			return tls.Certificate{}, "", err
		}
		key = k
	}

	certPEM, _ := os.ReadFile(certPath)
	if !certCovers(certPEM, hosts) {
		if signer == nil {
			return tls.Certificate{}, "", fmt.Errorf("CA not loaded; cannot issue HTTPS certificate (run scripts/init-ca.sh)")
		}
		leaf, err := signer.IssueServerCert(&key.PublicKey, hosts, apiCertTTL)
		if err != nil {
			return tls.Certificate{}, "", err
		}
		certPEM = append(leaf, signer.ChainPEM()...)
		if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
			return tls.Certificate{}, "", err
		}
	}

	keyDER, _ := x509.MarshalECPrivateKey(key)
	cert, err := tls.X509KeyPair(certPEM, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	if err != nil {
		return tls.Certificate{}, "", err
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	sum := sha256.Sum256(spki)
	return cert, "sha256//" + base64.StdEncoding.EncodeToString(sum[:]), nil
}

// certCovers reports whether the first certificate in certPEM is valid for more
// than the renewal window and lists every host.
func certCovers(certPEM []byte, hosts []string) bool {
	blk, _ := pem.Decode(certPEM)
	if blk == nil {
		return false
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil || time.Until(c.NotAfter) < apiCertRenewal {
		return false
	}
	for _, h := range hosts {
		if c.VerifyHostname(h) != nil {
			return false
		}
	}
	return true
}

// virtualAdapter matches interface names of hypervisor, container and VPN adapters,
// whose addresses other machines on the LAN usually cannot reach.
var virtualAdapter = regexp.MustCompile(`(?i)vmware|vmnet|virtualbox|vbox|vethernet|hyper-v|docker|veth|virbr|br-|warp|cloudflare|tailscale|zerotier|wireguard|wg\d|tun\d|tap\d|utun`)

// preferredLANAddress picks the address most likely reachable by hosts on the LAN
// for default public URLs: physical adapters before virtual/VPN ones, then
// 192.168/16, 10/8, 172.16/12, then any other non-loopback IPv4.
func preferredLANAddress() string {
	best, bestRank := "localhost", 99
	ifaces, _ := net.Interfaces()
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipn.IP.To4()
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			rank := 3
			switch {
			case ip[0] == 192 && ip[1] == 168:
				rank = 0
			case ip[0] == 10:
				rank = 1
			case ip[0] == 172 && ip[1]&0xf0 == 16:
				rank = 2
			}
			if virtualAdapter.MatchString(ifc.Name) {
				rank += 10
			}
			if rank < bestRank {
				best, bestRank = ip.String(), rank
			}
		}
	}
	return best
}

// portOf returns the port of a listen address such as ":9443".
func portOf(addr string) string {
	if _, p, err := net.SplitHostPort(addr); err == nil {
		return p
	}
	return strings.TrimPrefix(addr, ":")
}

// loadOrCreateLinkKey loads pki/link.key, the master's link signing key
// (ECDSA P-256), creating it once. Agents pin its public key.
func loadOrCreateLinkKey(pkiDir string) (crypto.Signer, error) {
	path := filepath.Join(pkiDir, "link.key")
	if b, err := os.ReadFile(path); err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, fmt.Errorf("%s: no PEM block", path)
		}
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		s, ok := k.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("%s: not a signing key", path)
		}
		return s, nil
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return k, nil
}

// linkPublicPEM is the link key's public half, as sent to agents.
func linkPublicPEM(k crypto.Signer) string {
	der, err := x509.MarshalPKIXPublicKey(k.Public())
	if err != nil {
		return ""
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// pickLinkCert serves the publicly trusted certificate to connections for the
// link host (agents behind SSL inspection; the firewall checks it against public
// CAs) and the SuperPower-CA certificate to everything else.
func pickLinkCert(names []string, public *tls.Certificate, own tls.Certificate) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		for _, n := range names {
			if public != nil && n != "" && strings.EqualFold(h.ServerName, n) {
				return public, nil
			}
		}
		return &own, nil
	}
}

func containsFold(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// linkNames: --link-cert-names, or the --link-host name.
func linkNames(list, host string) []string {
	if strings.TrimSpace(list) == "" {
		return []string{hostOnly(host)}
	}
	var out []string
	for _, n := range strings.Split(list, ",") {
		if n = strings.TrimSpace(n); n != "" {
			out = append(out, hostOnly(n))
		}
	}
	return out
}

// hostOnly drops a ":port" from host[:port].
func hostOnly(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return h
}

// loadGUICert loads an optional publicly trusted certificate (e.g. *.example.com)
// for the console port only. Agents and installers keep the SuperPower-CA certificate:
// agents trust only that CA, and installer one-liners pin its key.
func loadGUICert(certPath, keyPath string) (*tls.Certificate, error) {
	if certPath == "" {
		return nil, nil
	}
	c, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("--gui-cert/--gui-key: %w", err)
	}
	if c.Leaf == nil {
		if c.Leaf, err = x509.ParseCertificate(c.Certificate[0]); err != nil {
			return nil, err
		}
	}
	if time.Now().After(c.Leaf.NotAfter) {
		return nil, fmt.Errorf("--gui-cert expired on %s", c.Leaf.NotAfter.Format("2006-01-02"))
	}
	return &c, nil
}

// pickGUICert serves the public certificate to browsers asking for a name it
// covers (SNI), and the SuperPower certificate otherwise (IP access, superpower CLI).
func pickGUICert(public *tls.Certificate, own tls.Certificate) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if public != nil && h.ServerName != "" && public.Leaf.VerifyHostname(h.ServerName) == nil {
			return public, nil
		}
		return &own, nil
	}
}
