// Command master is the MVP SuperPower node: it mints install/uninstall
// codes, verifies enrollment and issues agent certificates, authorizes uninstalls,
// and accepts agent connections on the mTLS gateway. It is intentionally compact
// (in-memory store, CA from disk) so the full install→run→uninstall flow can be
// exercised locally; production replaces the store with PostgreSQL, the CA with
// Vault PKI/HSM, and adds OIDC/RBAC on the API (see docs/).
package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"superpower/master/claude"
	"superpower/master/gateway"
	"superpower/master/internal/auth"
	"superpower/master/internal/ca"
	"superpower/master/internal/store"
	"superpower/master/policy"
	"superpower/master/shared"
	"superpower/master/shared/seclink"
)

func main() {
	httpsAddr := flag.String("https", ":9443", "HTTPS listen address for the web GUI and the full API")
	legacyAddr := flag.String("legacy-http", ":8080", "plain-HTTP listen address serving ONLY agent/installer routes (for agents enrolled before HTTPS); empty disables")
	gwAddr := flag.String("gateway", ":443", "the agents' port: gateway (mTLS WSS) plus install, download and enroll routes; 443 passes most outbound firewalls")
	gwLegacy := flag.String("gateway-legacy", ":8443", "extra gateway address for agents enrolled when the gateway was on 8443; empty disables")
	gatewayURL := flag.String("gateway-url", "", "gateway URL handed to agents at enrollment (default wss://<LAN address>:8443/agent)")
	publicURL := flag.String("public-url", "", "master base URL baked into generated installers and agents (default https://<LAN address> on the --gateway port, so agents need only that one port)")
	tlsHosts := flag.String("tls-hosts", "", "extra comma-separated DNS names/IPs for the HTTPS certificate (localhost, hostname and local IPv4s are always included)")
	guiDir := flag.String("gui-dir", "gui/out", "directory with the exported web GUI (cd gui && npm run build)")
	pkiDir := flag.String("pki", "pki/out", "directory with int-ca.crt/int-ca.key/ca-chain.crt/gateway.crt/gateway.key")
	policyMode := flag.String("policy-mode", "admin", "command policy: 'strict' (high-risk needs approval) or 'admin' (run everything except the catastrophic denylist)")
	allowDangerous := flag.Bool("allow-dangerous", false, "also bypass the catastrophic denylist (rm -rf /, mkfs, fork bombs) — use with extreme care")
	guiCertPath := flag.String("gui-cert", "", "optional publicly trusted certificate (PEM, with chain) for the console port, e.g. *.example.com; agents keep the SuperPower CA certificate")
	guiKeyPath := flag.String("gui-key", "", "private key (PEM) for --gui-cert")
	linkHost := flag.String("link-host", "", "hostname for agents behind SSL deep inspection (e.g. link.example.com); needs a publicly trusted certificate for it (--link-cert/--link-key, or a --gui-cert that covers it)")
	linkCertPath := flag.String("link-cert", "", "publicly trusted certificate (PEM, with chain) for --link-host, served on the agents' port")
	linkCertKey := flag.String("link-key", "", "private key (PEM) for --link-cert")
	linkCertNames := flag.String("link-cert-names", "", "names on the agents' port that present the --link-cert (comma-separated; default: the --link-host name). Leave the main name out while agents are being moved to the link")
	publicConsole := flag.Duration("public-console", 0, "TEMPORARY: also serve the web GUI and API on the agents' port (e.g. https://superpower.example.com/) for this long, e.g. 30m; it switches itself off after that. 0 = off")
	linkPrivacy := flag.String("link-privacy", "encrypted", "privacy agents are told to use on the link (agents 1.8.2+): encrypted or visible")
	linkModes := flag.String("link-modes", "visible,encrypted", "inspection-mode privacy the master accepts: visible (customer's inspection can read, nobody can alter) and/or encrypted")
	certTTL := flag.Duration("agent-cert-ttl", 24*time.Hour, "lifetime of agent client certificates; agents are sent a renewed one when half of it is left")
	guiOrigins := flag.String("gui-origin", "http://localhost:3000", "comma-separated extra browser origins allowed to call the API (CORS), e.g. the Next.js dev server; the built-in GUI is same-origin")
	flag.Parse()
	startLogFile() // also data/logs/master.log, shown on the console's Logs page
	// `master new-approval-password <user>`: on the master machine only — sets a
	// random approval password and writes it to data/approval-password-<user>.txt
	// (owner-only); it is never printed. Stop the master first.
	if flag.Arg(0) == "new-approval-password" {
		user := flag.Arg(1)
		if user == "" {
			user = "admin"
		}
		a, err := auth.New("data/users.json")
		if err != nil {
			log.Fatalf("new approval password: %v", err)
		}
		pw, err := a.NewRandomApproval(user)
		if err != nil {
			log.Fatalf("new approval password: %v", err)
		}
		path := "data/approval-password-" + user + ".txt"
		body := "SuperPower approval password\nuser: " + user + "\napproval password: " + pw +
			"\n\nUse it in the \"Confirm it's you\" dialog (remove, restore, update, decommission ...).\n" +
			"Save it in your password manager, then DELETE this file.\n"
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			log.Fatalf("write %s: %v", path, err)
		}
		_ = exec.Command("icacls", path, "/inheritance:r", "/grant:r", os.Getenv("USERNAME")+":F", "SYSTEM:F", "Administrators:F").Run()
		log.Printf("audit: approval password set on the master machine user=%q (random, written to %s)", user, path)
		fmt.Printf("New approval password for %s written to %s (not shown here). Save it, then delete the file.\n", user, path)
		return
	}
	// `master reset-approval-password <user>`: on the master machine only (it edits
	// data/users.json), for a forgotten approval password. Stop the master first.
	if flag.Arg(0) == "reset-approval-password" {
		user := flag.Arg(1)
		if user == "" {
			user = "admin"
		}
		a, err := auth.New("data/users.json")
		if err == nil {
			err = a.ResetApproval(user)
		}
		if err != nil {
			log.Fatalf("reset approval password: %v", err)
		}
		log.Printf("audit: approval password reset on the master machine user=%q", user)
		fmt.Printf("Approval password of %s cleared: sensitive actions use the login password until a new one is set (Account page).\n", user)
		return
	}
	go func() { // desktop recordings are kept for recordKeepDays
		for {
			pruneRecordings()
			time.Sleep(24 * time.Hour)
		}
	}()

	hosts := apiHosts(*tlsHosts)
	lan := preferredLANAddress()
	guiURL := httpsURL(lan, portOf(*httpsAddr))
	if *publicURL == "" {
		*publicURL = httpsURL(lan, portOf(*gwAddr))
	}
	if *gatewayURL == "" {
		*gatewayURL = "wss://" + net.JoinHostPort(lan, portOf(*gwAddr)) + "/agent"
	}
	log.Printf("agent URL %s, gateway URL %s, web GUI %s (override with --public-url / --gateway-url)", *publicURL, *gatewayURL, guiURL)
	// With a public address set, office agents still get the LAN address.
	lanURL, lanGatewayURL := httpsURL(lan, portOf(*gwAddr)), "wss://"+net.JoinHostPort(lan, portOf(*gwAddr))+"/agent"
	if lanURL == *publicURL && lanGatewayURL == *gatewayURL {
		lanURL, lanGatewayURL = "", ""
	} else {
		log.Printf("office (private address) agents use %s, gateway %s", lanURL, lanGatewayURL)
	}

	authn, err := auth.New("data/users.json")
	if err != nil {
		log.Fatalf("load users: %v", err)
	}
	if created, err := authn.Bootstrap("data/initial-admin-password.txt"); err != nil {
		log.Fatalf("create initial admin: %v", err)
	} else if created {
		log.Printf("created initial operator 'admin'; its password is in data/initial-admin-password.txt (change it after first login)")
	}

	st := store.New("data/agents.json")

	signer, err := ca.Load(
		*pkiDir+"/int-ca.crt", *pkiDir+"/int-ca.key", *pkiDir+"/ca-chain.crt", *certTTL)
	if err != nil {
		log.Printf("WARNING: CA not loaded (%v). Run scripts/init-ca.sh. Enrollment will fail until then.", err)
	}

	// Build the agent gateway and wire live status into the store.
	gw := gateway.New()
	gw.OnStatus = func(agentID string, online bool) {
		if online {
			st.SetStatus(agentID, "online")
		} else {
			st.SetStatus(agentID, "offline")
		}
	}
	// Repopulate the registry when an agent (re)registers — recovers agents after
	// a master restart without needing re-enrollment.
	gw.OnRegister = func(agentID, customerID, siteID, hostname, os, version string, caps []string, ip string, ips []string) {
		var features []string // the install-time edition, from the advertised capabilities
		for _, c := range caps {
			if c == shared.FeatureShell || c == shared.FeatureDesktop {
				features = append(features, c)
			}
		}
		st.UpsertAgent(agentID, customerID, siteID, hostname, os, version, features, ip, ips)
	}
	gw.OnEvent = func(agentID, ip string, p shared.EventPayload) {
		if p.Kind == "tamper" {
			log.Printf("audit: agent tamper attempt agent=%s from=%s detail=%q", agentID, ip, p.Detail)
		}
	}
	gw.Allow = func(agentID, ip string, issued time.Time) bool {
		if st.Allowed(agentID, issued) {
			return true
		}
		st.NoteRefused(agentID, ip) // shown on the Agents page with a Restore button
		return false
	}
	if signer != nil {
		gw.Renew = signer.RenewAgentCert
		gw.RenewBefore = *certTTL / 2
	}

	pol := policy.NewDefaultEngine()
	pol.AdminMode = (*policyMode == "admin")
	pol.AllowDangerous = *allowDangerous
	log.Printf("policy mode: %s (allow-dangerous=%v)", *policyMode, *allowDangerous)

	apiCert, apiPin, err := loadOrIssueAPICert(signer, *pkiDir, hosts)
	if err != nil {
		log.Fatalf("HTTPS certificate: %v", err)
	}
	log.Printf("HTTPS certificate covers %s (key pin %s)", strings.Join(hosts, ", "), apiPin)
	guiCert, err := loadGUICert(*guiCertPath, *guiKeyPath)
	if err != nil {
		log.Fatalf("console certificate: %v", err)
	}
	linkKey, err := loadOrCreateLinkKey(*pkiDir)
	if err != nil {
		log.Fatalf("link signing key: %v", err)
	}
	log.Printf("link signing key %s (agents pin it for SSL-inspection mode)", seclink.Fingerprint(linkKey.Public()))
	var linkCert *tls.Certificate
	linkURL := ""
	if *linkHost != "" {
		if linkCert, err = loadGUICert(*linkCertPath, *linkCertKey); err != nil {
			log.Fatalf("link certificate: %v", err)
		}
		if linkCert == nil && guiCert != nil && guiCert.Leaf.VerifyHostname(hostOnly(*linkHost)) == nil {
			linkCert = guiCert
		}
		if linkCert == nil || linkCert.Leaf.VerifyHostname(hostOnly(*linkHost)) != nil {
			log.Printf("WARNING: --link-host %s has no publicly trusted certificate (--link-cert): inspecting firewalls will not trust it", *linkHost)
		} else {
			log.Printf("inspection-compatible address wss://%s/agent/link (certificate %q from %s, until %s)", *linkHost,
				linkCert.Leaf.Subject.CommonName, linkCert.Leaf.Issuer.CommonName, linkCert.Leaf.NotAfter.Format("2006-01-02"))
		}
		linkURL = "wss://" + *linkHost + "/agent/link"
	}
	if guiCert != nil {
		log.Printf("console also serves %q (issued by %s, until %s) to browsers using %s",
			guiCert.Leaf.Subject.CommonName, guiCert.Leaf.Issuer.CommonName, guiCert.Leaf.NotAfter.Format("2006-01-02"), strings.Join(guiCert.Leaf.DNSNames, ", "))
	}

	srv := &apiServer{store: st, ca: signer, gatewayURL: *gatewayURL, publicURL: *publicURL, lanURL: lanURL, lanGatewayURL: lanGatewayURL, gw: gw, pol: pol, auth: authn, apiPin: apiPin, guiCert: guiCert, linkKey: linkKey, linkURL: linkURL,
		linkReady: linkCert != nil && containsFold(linkNames(*linkCertNames, *linkHost), hostOnly(*linkHost)),
		guiAddr:   *httpsAddr, agentAddr: *gwAddr, started: time.Now(), short: loadShortLinks("data/short-links.json")}
	srv.loadAIConfig()
	srv.loadSessions()
	srv.shells = newShellManager(srv) // kept shells: resumed when their agents reconnect
	gw.OnKeptFrame = srv.shells.onFrame
	gw.OnKeptSessions = srv.shells.onKept
	onStatus := gw.OnStatus
	gw.OnStatus = func(agentID string, online bool) {
		onStatus(agentID, online)
		srv.shells.onStatus(agentID, online)
	}

	// Agent/host routes: public because each is gated by its own one-time code or org
	// token. Served on HTTPS and, for agents enrolled before HTTPS, on legacy HTTP.
	agentRoutes := func(m *http.ServeMux) {
		m.HandleFunc("GET /healthz", srv.healthz)                                       // installer connectivity check
		m.HandleFunc("POST /api/v1/enroll", srv.enroll)                                 // agent → verify + cert (install code)
		m.HandleFunc("POST /api/v1/agents/{id}/uninstall-authorize", srv.uninstallAuth) // agent → verify (uninstall code)
		m.HandleFunc("GET /install/{token}", srv.installScript)                         // host → self-contained install.sh (org token)
		m.HandleFunc("GET /install/{token}/windows", srv.installWindows)                // host → install.ps1 (org token, ?mode=cli|desktop&group=)
		m.HandleFunc("GET /install/{token}/windows.exe", srv.installWindowsExe)
		m.HandleFunc("GET /i/{code}", srv.shortInstall)         // host → same installer, short link from the Deploy page         // host → pre-configured setup exe (?mode=&group=)
		m.HandleFunc("GET /ca-chain.crt", srv.caChain)          // host → CA chain to verify the master
		m.HandleFunc("GET /cli/setup.ps1", srv.cliSetupWindows) // another computer → superpower CLI + Claude Code setup
		m.HandleFunc("GET /cli/setup.sh", srv.cliSetupUnix)
		m.Handle("GET /download/", agentDownloads("dist")) // agent binaries + checksums only
		m.Handle("GET /installers/", http.StripPrefix("/installers/", http.FileServer(http.Dir("deploy"))))
	}

	// --- HTTPS: web GUI + full API ---
	// Operator routes require a login session (p = protected).
	p := func(h http.HandlerFunc) http.HandlerFunc { return authn.Require(auditCalls(h)) }
	// pe: sensitive actions also need the password re-entered in the last 5 minutes.
	pe := func(h http.HandlerFunc) http.HandlerFunc { return p(authn.RequireElevated(h)) }
	admin := authn.RequireAdmin // users and Claude settings: admins only
	mux := http.NewServeMux()
	agentRoutes(mux)
	mux.HandleFunc("POST /api/v1/auth/login", srv.login)                                         // public: operator login → session token
	mux.HandleFunc("POST /api/v1/auth/logout", p(srv.logout))                                    // GUI → end session
	mux.HandleFunc("GET /api/v1/auth/sessions", p(srv.listLogins))                               // GUI Audit → who is connected (user, IP, client)
	mux.HandleFunc("DELETE /api/v1/auth/sessions/{id}", pe(srv.revokeLogin))                     // GUI Audit → sign a login out
	mux.HandleFunc("POST /api/v1/auth/elevate", p(srv.elevate))                                  // GUI → re-enter password for sensitive actions (5 min)
	mux.HandleFunc("POST /api/v1/auth/approval-password", p(srv.setApproval))                    // Account → separate password for sensitive actions
	mux.HandleFunc("GET /api/v1/users", p(admin(srv.listUsers)))                                 // Users page (admins)
	mux.HandleFunc("POST /api/v1/users", pe(admin(srv.createUser)))                              // add a user (login + approval password)
	mux.HandleFunc("DELETE /api/v1/users/{name}", pe(admin(srv.deleteUser)))                     // remove a user (ends their logins)
	mux.HandleFunc("POST /api/v1/users/{name}/password", pe(admin(srv.resetUserPassword)))       // set a user's login password
	mux.HandleFunc("POST /api/v1/users/{name}/approval-reset", pe(admin(srv.resetUserApproval))) // clear a user's approval password
	mux.HandleFunc("GET /api/v1/auth/me", p(srv.me))                                             // GUI → current operator
	mux.HandleFunc("POST /api/v1/auth/password", p(srv.changePassword))                          // GUI → change own password
	mux.HandleFunc("GET /api/v1/dashboard/summary", p(srv.dashboardSummary))
	mux.HandleFunc("GET /api/v1/agents", p(srv.listAgents))
	mux.HandleFunc("POST /api/v1/agents/enroll", pe(srv.genEnrollCode))                 // GUI → install code
	mux.HandleFunc("POST /api/v1/agents/{id}/uninstall-code", pe(srv.genUninstallCode)) // GUI → uninstall code
	mux.HandleFunc("POST /api/v1/agents/{id}/exec", p(srv.exec))                        // GUI Terminal → run command (RTR)
	mux.HandleFunc("POST /api/v1/agents/{id}/sessions", p(srv.sessionTicket))           // GUI → one-time ticket for a live session
	mux.HandleFunc("GET /api/v1/agents/{id}/sessions/ws", srv.sessionSocket)            // GUI → Shell / Remote Desktop WebSocket (ticket-gated)
	mux.HandleFunc("GET /api/v1/shells", p(srv.listShells))                             // kept shells (?agent=, &closed=1)
	mux.HandleFunc("POST /api/v1/shells", p(srv.createShell))                           // start (or reuse by name) a kept shell
	mux.HandleFunc("GET /api/v1/shells/{id}", p(srv.getShell))                          //
	mux.HandleFunc("DELETE /api/v1/shells/{id}", p(srv.deleteShell))                    // end it on the agent
	mux.HandleFunc("POST /api/v1/shells/{id}/input", p(srv.shellInput))                 // type into it
	mux.HandleFunc("POST /api/v1/shells/{id}/resize", p(srv.shellResize))               //
	mux.HandleFunc("GET /api/v1/shells/{id}/output", p(srv.shellOutputH))               // output since an offset (long poll)
	mux.HandleFunc("GET /api/v1/shells/{id}/history", p(srv.shellHistory))              // full saved output (tail / grep)
	mux.HandleFunc("POST /api/v1/shells/{id}/ticket", p(srv.shellTicket))               // one-time ticket for /ws
	mux.HandleFunc("GET /api/v1/shells/{id}/ws", srv.shellSocket)                       // GUI / CLI → watch + type (ticket-gated)
	mux.HandleFunc("GET /api/v1/sessions", p(srv.listSessions))                         // GUI → previous live sessions (?agent=)
	mux.HandleFunc("GET /api/v1/sessions/{id}/transcript", p(srv.sessionTranscript))    // GUI → saved shell output
	mux.HandleFunc("POST /api/v1/orgs/{org}/groups", p(srv.createGroup))                // GUI → add a group to an org
	mux.HandleFunc("DELETE /api/v1/orgs/{org}/groups/{group}", pe(srv.deleteGroup))     // GUI → delete a group (agents → Default)
	mux.HandleFunc("GET /api/v1/agents/removed", p(srv.listRemoved))                    // GUI → removed agents (still trying to connect?)
	mux.HandleFunc("POST /api/v1/agents/{id}/restore", pe(srv.restoreAgent))            // GUI → undo Remove
	mux.HandleFunc("DELETE /api/v1/agents/{id}", pe(srv.deleteAgent))                   // GUI → remove an agent from the console
	mux.HandleFunc("DELETE /api/v1/orgs/{org}", pe(srv.deleteOrg))                      // GUI → delete an org (no agents left)
	mux.HandleFunc("POST /api/v1/agents/{id}/group", p(srv.moveAgent))                  // GUI → move an agent to another group
	mux.HandleFunc("PATCH /api/v1/agents/{id}", p(srv.updateAgentInfo))                 // GUI → edit name, manual IP, location, owner, notes, tags
	mux.HandleFunc("PATCH /api/v1/orgs/{org}/groups/{group}", p(srv.renameGroup))       // GUI → rename a group
	mux.HandleFunc("PATCH /api/v1/orgs/{org}", p(srv.renameOrg))                        // GUI → rename an organization
	mux.HandleFunc("GET /api/v1/deploy", p(srv.deployInfo))
	mux.HandleFunc("GET /api/v1/audit", p(srv.auditLog))                                        // GUI Audit → who did what (?user=&agent=&action=&q=&since=&until=&format=csv)
	mux.HandleFunc("GET /api/v1/sessions/{id}/recording", p(srv.sessionRecording))              // GUI Audit → desktop recording frames
	mux.HandleFunc("GET /api/v1/sessions/{id}/recording/{frame}", p(srv.sessionRecordingFrame)) // one recorded frame (JPEG)
	mux.HandleFunc("GET /api/v1/logs", p(srv.masterLogs))                                       // GUI Logs → newest master log lines
	mux.HandleFunc("GET /api/v1/settings", p(srv.settingsInfo))                                 // GUI Settings → how this master is set up
	mux.HandleFunc("POST /api/v1/agents/{id}/control", pe(srv.agentControl))                    // GUI → approve stop / allow local stop (tamper protection)
	mux.HandleFunc("GET /api/v1/agents/latest", p(srv.latestAgentInfo))                         // GUI → newest agent build on this master
	mux.HandleFunc("POST /api/v1/agents/update", pe(srv.updateAgents))                          // GUI → push the newest build to agents                            // GUI Deploy page → command + download for OS/org/group
	mux.HandleFunc("POST /api/v1/orgs", p(srv.createOrg))                                       // GUI → create org (+ permanent token)
	mux.HandleFunc("GET /api/v1/orgs", p(srv.listOrgs))                                         // GUI → list orgs
	mux.HandleFunc("POST /api/v1/ai/chat", p(srv.aiChat))                                       // GUI AI Assistant → Claude
	mux.HandleFunc("GET /api/v1/ai/config", p(srv.aiConfigGet))                                 // GUI → is Claude configured?
	mux.HandleFunc("POST /api/v1/ai/config", pe(admin(srv.aiConfigSet)))                        // GUI → set engine/key/model
	mux.HandleFunc("GET /api/v1/ai/sessions", p(srv.aiSessionsList))                            // GUI → saved chats
	mux.HandleFunc("GET /api/v1/ai/sessions/{id}", p(srv.aiSessionGet))                         // GUI → one transcript
	mux.HandleFunc("DELETE /api/v1/ai/sessions/{id}", p(srv.aiSessionDelete))                   // GUI → delete chat
	mux.Handle("GET /", guiHandler(*guiDir))                                                    // exported Next.js GUI (same origin as the API)

	// Optional client certificates let enrolled agents prove their identity
	// (uninstall-authorize checks the certificate CN); browsers are not asked for one.
	clientCAs := x509.NewCertPool()
	if signer != nil {
		clientCAs.AppendCertsFromPEM(signer.ChainPEM())
	}
	httpsServer := &http.Server{
		Addr:              *httpsAddr,
		Handler:           securityHeaders(cors(mux, *guiOrigins)),
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: gateway.AgentClientAuth(&tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: pickGUICert(guiCert, apiCert),
		}, clientCAs, false),
	}
	go func() {
		log.Printf("HTTPS (web GUI + API) listening on %s → %s", *httpsAddr, guiURL)
		if err := httpsServer.ListenAndServeTLS("", ""); err != nil {
			log.Fatalf("https server: %v", err)
		}
	}()

	// --- Legacy plain HTTP: agent/installer routes only, never operator login or API ---
	if *legacyAddr != "" {
		legacy := http.NewServeMux()
		agentRoutes(legacy)
		legacy.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			httpErr(w, http.StatusForbidden, "the web GUI and operator API are only available over HTTPS at "+guiURL)
		})
		go func() {
			log.Printf("legacy HTTP (agent/installer routes only) listening on %s", *legacyAddr)
			if err := (&http.Server{Addr: *legacyAddr, Handler: legacy, ReadHeaderTimeout: 10 * time.Second}).ListenAndServe(); err != nil {
				log.Fatalf("legacy http server: %v", err)
			}
		}()
	}

	// --- Agents' port (default 443): gateway + install/download/enroll on one port ---
	// It presents the API certificate (so installer key pins match) and verifies an
	// agent certificate when one is sent; /agent itself refuses connections without one.
	amux := http.NewServeMux()
	agentRoutes(amux)
	amux.HandleFunc("GET /{$}", landingPage) // public homepage (only here: :9443's "/" is the console)
	amux.HandleFunc("GET /robots.txt", robotsTxt)
	amux.HandleFunc("GET /favicon.ico", landingAsset("favicon.ico", "image/x-icon"))
	amux.HandleFunc("GET /logo.png", landingAsset("logo.png", "image/png"))
	amux.HandleFunc("GET /wordmark.png", landingAsset("wordmark.png", "image/png"))
	amux.HandleFunc("GET /wordmark-dark.png", landingAsset("wordmark-dark.png", "image/png"))
	amux.HandleFunc("/agent", gw.HandleAgent)
	amux.HandleFunc("/agent/link", gw.HandleLink) // agents behind SSL deep inspection
	agentHandler := http.Handler(amux)
	if *publicConsole > 0 {
		agentHandler = publicConsoleHandler(amux, securityHeaders(cors(mux, *guiOrigins)), time.Now().Add(*publicConsole))
	}
	agentServer := &http.Server{
		Addr: *gwAddr, Handler: agentHandler, ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: gateway.AgentClientAuth(&tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: pickLinkCert(linkNames(*linkCertNames, *linkHost), linkCert, apiCert),
		}, clientCAs, false),
	}
	gw.Link = &gateway.LinkConfig{Key: linkKey, Pool: clientCAs, Modes: strings.Split(*linkModes, ",")}
	go func() {
		log.Printf("agent port (gateway + install routes) listening on %s → %s", *gwAddr, *publicURL)
		if err := agentServer.ListenAndServeTLS("", ""); err != nil {
			log.Fatalf("agent port: %v", err)
		}
	}()
	// Agents enrolled while the gateway was on 8443 keep working, and are told the new
	// address on connect (agents 1.2.0+ switch over by themselves).
	linkPub := linkPublicPEM(linkKey)
	gw.Advertise = &shared.ConfigUpdatePayload{GatewayURL: *gatewayURL, MasterURL: *publicURL, Endpoints: srv.endpointsFor(false), LinkKey: linkPub, LinkURL: linkURL, LinkPrivacy: *linkPrivacy}
	if lanURL != "" {
		gw.AdvertiseLAN = &shared.ConfigUpdatePayload{GatewayURL: lanGatewayURL, MasterURL: lanURL, Endpoints: srv.endpointsFor(true), LinkKey: linkPub, LinkURL: linkURL, LinkPrivacy: *linkPrivacy}
	}
	startGateway(gw, *pkiDir, *gwLegacy)

	select {} // block forever
}

func startGateway(gw *gateway.Gateway, pkiDir string, addrs ...string) {
	serverCrt, errC := os.ReadFile(pkiDir + "/gateway.crt")
	serverKey, errK := os.ReadFile(pkiDir + "/gateway.key")
	caPEM, errA := os.ReadFile(pkiDir + "/ca-chain.crt")
	if errC != nil || errK != nil || errA != nil {
		log.Printf("WARNING: gateway TLS material missing in %s; gateway disabled (agents can enroll but not connect). Run scripts/init-ca.sh.", pkiDir)
		return
	}
	cert, err := tls.X509KeyPair(serverCrt, serverKey)
	if err != nil {
		log.Printf("WARNING: gateway cert/key invalid: %v; gateway disabled", err)
		return
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)

	gmux := http.NewServeMux()
	gmux.HandleFunc("/agent", gw.HandleAgent)

	for _, addr := range addrs {
		if addr == "" {
			continue
		}
		server := &http.Server{Addr: addr, Handler: gmux, TLSConfig: gateway.TLSConfig(cert, pool)}
		go func(addr string) {
			log.Printf("agent gateway (mTLS) listening on %s", addr)
			if err := server.ListenAndServeTLS("", ""); err != nil {
				log.Fatalf("gateway %s: %v", addr, err)
			}
		}(addr)
	}
}

// httpsURL is https://host[:port], leaving out the default port 443.
func httpsURL(host, port string) string {
	if port == "443" {
		return "https://" + host
	}
	return "https://" + net.JoinHostPort(host, port)
}

// --- handlers ---

type apiServer struct {
	short      *shortLinks // /i/CODE short install links
	store      *store.Store
	ca         *ca.CA
	gatewayURL string
	publicURL  string
	// lanURL / lanGatewayURL are the office addresses when they differ from the
	// public ones (else empty); see network.go.
	lanURL        string
	lanGatewayURL string
	gw            *gateway.Gateway
	pol           *policy.Engine
	auth          *auth.Auth
	apiPin        string // curl --pinnedpubkey value of the HTTPS key (for installers)
	guiAddr       string // --https listen address (GUI + API)
	agentAddr     string // --gateway listen address (agents)
	started       time.Time
	linkKey       crypto.Signer    // signs inspection-mode handshakes and enrollment replies
	linkURL       string           // wss://<link host>/agent/link, or ""
	linkReady     bool             // the link host presents the public certificate (universal installers work)
	guiCert       *tls.Certificate // optional public certificate on the console port

	aiMu      sync.Mutex
	aiKey     string
	aiModel   string
	aiEngine  string // "claude_code" (default) or "api_key"
	claudeBin string // path to the Claude Code CLI (claude_code engine)

	sessMu sync.Mutex
	sess   map[string]*aiSession // conversation_id -> saved chat

	tickets ticketStore   // one-time tickets for live-session WebSockets
	shells  *shellManager // kept shells (outlive the operator's connection)
}

// aiSession is a saved chat, persisted locally so conversations survive restarts
// and follow-ups continue the same Claude Code session (native memory).
type aiSession struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	ClaudeSID string    `json:"claude_sid"` // Claude Code session id for --resume
	Messages  []histMsg `json:"messages"`
	UpdatedAt time.Time `json:"updated_at"`
}

const aiSessionsPath = "data/ai-sessions.json"

func (s *apiServer) loadSessions() {
	s.sess = map[string]*aiSession{}
	if b, err := os.ReadFile(aiSessionsPath); err == nil {
		_ = json.Unmarshal(b, &s.sess)
	}
}

func (s *apiServer) saveSessionsLocked() {
	_ = os.MkdirAll("data", 0o700)
	if b, err := json.MarshalIndent(s.sess, "", "  "); err == nil {
		_ = os.WriteFile(aiSessionsPath, b, 0o600)
	}
}

func newConvID() string { return "CONV-" + time.Now().UTC().Format("20060102T150405.000000000") }

// getOrCreateSession returns the session for id, creating one if id is empty/unknown.
func (s *apiServer) getOrCreateSession(id string) *aiSession {
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	if s.sess == nil {
		s.sess = map[string]*aiSession{}
	}
	if id != "" {
		if se, ok := s.sess[id]; ok {
			return se
		}
	}
	se := &aiSession{ID: newConvID(), UpdatedAt: time.Now()}
	s.sess[se.ID] = se
	return se
}

// aiSessionsList returns saved chats (newest first), without message bodies.
func (s *apiServer) aiSessionsList(w http.ResponseWriter, r *http.Request) {
	s.sessMu.Lock()
	out := make([]map[string]any, 0, len(s.sess))
	for _, se := range s.sess {
		out = append(out, map[string]any{"id": se.ID, "title": se.Title, "updated_at": se.UpdatedAt, "messages": len(se.Messages)})
	}
	s.sessMu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		return out[i]["updated_at"].(time.Time).After(out[j]["updated_at"].(time.Time))
	})
	writeJSON(w, out)
}

// aiSessionGet returns one chat's full transcript.
func (s *apiServer) aiSessionGet(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.sessMu.Lock()
	se, ok := s.sess[id]
	s.sessMu.Unlock()
	if !ok {
		httpErr(w, http.StatusNotFound, "no such conversation")
		return
	}
	writeJSON(w, map[string]any{"id": se.ID, "title": se.Title, "messages": se.Messages})
}

// aiSessionDelete removes a saved chat.
func (s *apiServer) aiSessionDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.sessMu.Lock()
	delete(s.sess, id)
	s.saveSessionsLocked()
	s.sessMu.Unlock()
	writeJSON(w, map[string]any{"ok": true})
}

const aiConfigPath = "data/ai.json"

// defaultClaudeBin is the Claude Code CLI on this master host (npm global install).
func defaultClaudeBin() string {
	if runtime.GOOS == "windows" {
		if p := os.Getenv("APPDATA"); p != "" {
			return p + `\npm\claude.cmd`
		}
		return `claude.cmd`
	}
	return "claude"
}

type aiConfig struct {
	APIKey    string `json:"api_key"`
	Model     string `json:"model"`
	Engine    string `json:"engine"`
	ClaudeBin string `json:"claude_bin"`
}

func (s *apiServer) loadAIConfig() {
	b, err := os.ReadFile(aiConfigPath)
	if err == nil {
		var c aiConfig
		if json.Unmarshal(b, &c) == nil {
			s.aiKey, s.aiModel, s.aiEngine, s.claudeBin = c.APIKey, c.Model, c.Engine, c.ClaudeBin
		}
	}
}

func (s *apiServer) engine() string {
	s.aiMu.Lock()
	e := s.aiEngine
	s.aiMu.Unlock()
	if e == "" {
		return "claude_code" // default: use the local Claude Code subscription
	}
	return e
}

func (s *apiServer) getClaudeBin() string {
	s.aiMu.Lock()
	b := s.claudeBin
	s.aiMu.Unlock()
	if b == "" {
		return defaultClaudeBin()
	}
	return b
}

func (s *apiServer) getAIModel() string {
	s.aiMu.Lock()
	m := s.aiModel
	s.aiMu.Unlock()
	if m == "" {
		m = os.Getenv("ANTHROPIC_MODEL")
	}
	return m // may be "" → engine chooses its default
}

// getAPIKey returns the Anthropic API key (api_key engine only).
func (s *apiServer) getAPIKey() string {
	s.aiMu.Lock()
	k := s.aiKey
	s.aiMu.Unlock()
	if k == "" {
		k = os.Getenv("ANTHROPIC_API_KEY")
	}
	return k
}

// aiConfigGet reports engine + whether Claude is usable (never returns secrets).
func (s *apiServer) aiConfigGet(w http.ResponseWriter, r *http.Request) {
	eng := s.engine()
	configured := false
	detail := ""
	if eng == "claude_code" {
		if err := claudeAvailable(s.getClaudeBin()); err != nil {
			detail = err.Error()
		} else {
			configured = true
		}
	} else {
		configured = s.getAPIKey() != ""
	}
	writeJSON(w, map[string]any{"configured": configured, "engine": eng, "model": s.getAIModel(), "claude_bin": s.getClaudeBin(), "detail": detail})
}

// aiConfigSet stores the engine + credentials (local, 0600).
func (s *apiServer) aiConfigSet(w http.ResponseWriter, r *http.Request) {
	var in aiConfig
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		httpErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	s.aiMu.Lock()
	if in.Engine != "" {
		s.aiEngine = in.Engine
	}
	if in.APIKey != "" {
		s.aiKey = strings.TrimSpace(in.APIKey)
	}
	s.aiModel = strings.TrimSpace(in.Model)
	s.claudeBin = strings.TrimSpace(in.ClaudeBin)
	cfg := aiConfig{APIKey: s.aiKey, Model: s.aiModel, Engine: s.aiEngine, ClaudeBin: s.claudeBin}
	s.aiMu.Unlock()
	_ = os.MkdirAll("data", 0o700)
	b, _ := json.Marshal(cfg)
	_ = os.WriteFile(aiConfigPath, b, 0o600)
	s.aiConfigGet(w, r)
}

// claudeAvailable checks the Claude Code CLI runs.
func claudeAvailable(bin string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var c *exec.Cmd
	if runtime.GOOS == "windows" {
		c = exec.CommandContext(ctx, "cmd", "/c", bin, "--version")
	} else {
		c = exec.CommandContext(ctx, bin, "--version")
	}
	if err := c.Run(); err != nil {
		return fmt.Errorf("Claude Code CLI not runnable at %q: %v (install Claude Code and log in, or set the path)", bin, err)
	}
	return nil
}

// --- operator authentication ---

func (s *apiServer) healthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{"ok": true})
}

func (s *apiServer) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil || in.Username == "" || in.Password == "" {
		httpErr(w, http.StatusBadRequest, "username and password are required")
		return
	}
	client := auth.ClientKey(r)
	tok, exp, err := s.auth.Login(strings.TrimSpace(in.Username), in.Password, client, auth.ClientName(r))
	if err != nil {
		log.Printf("audit: login failed user=%q from=%s client=%q: %v", in.Username, client, auth.ClientName(r), err)
		code := http.StatusUnauthorized
		if err != auth.ErrInvalidCredentials {
			code = http.StatusTooManyRequests
		}
		httpErr(w, code, err.Error())
		return
	}
	log.Printf("audit: login user=%q from=%s client=%q", in.Username, client, auth.ClientName(r))
	writeJSON(w, map[string]any{"token": tok, "expires_at": exp.Format(time.RFC3339), "username": in.Username})
}

func (s *apiServer) logout(w http.ResponseWriter, r *http.Request) {
	s.auth.Logout(auth.BearerToken(r))
	log.Printf("audit: logout user=%q from=%s", auth.Username(r), auth.ClientKey(r))
	writeJSON(w, map[string]any{"ok": true})
}

// elevate: re-enter the password; sensitive actions are then allowed for 5 minutes.
func (s *apiServer) elevate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil || in.Password == "" {
		httpErr(w, http.StatusBadRequest, "password is required")
		return
	}
	if err := s.auth.Elevate(auth.BearerToken(r), in.Password, auth.ClientKey(r)); err != nil {
		if err == auth.ErrApprovalNotSet || err == auth.ErrApprovalEachTime {
			code := "approval_not_set"
			if err == auth.ErrApprovalEachTime {
				code = "approval_each"
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"message": err.Error(), "code": code}})
			return
		}
		log.Printf("audit: password confirmation failed user=%q from=%s client=%q: %v", auth.Username(r), auth.ClientKey(r), auth.ClientName(r), err)
		code := http.StatusUnauthorized
		if err != auth.ErrInvalidCredentials {
			code = http.StatusTooManyRequests
		}
		httpErr(w, code, err.Error())
		return
	}
	log.Printf("audit: password confirmed user=%q from=%s client=%q (sensitive actions unlocked for %s)", auth.Username(r), auth.ClientKey(r), auth.ClientName(r), auth.ElevationTTL)
	writeJSON(w, map[string]any{"ok": true, "seconds": int(auth.ElevationTTL.Seconds())})
}

func (s *apiServer) me(w http.ResponseWriter, r *http.Request) {
	u := auth.Username(r)
	writeJSON(w, map[string]any{"username": u, "role": s.auth.Role(u), "approval_set": s.auth.HasApproval(u)})
}

// setApproval: Account page → set or change the separate approval password.
func (s *apiServer) setApproval(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Login   string `json:"login_password"`
		Current string `json:"current_approval_password"`
		New     string `json:"new_approval_password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
		httpErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	user := auth.Username(r)
	had := s.auth.HasApproval(user)
	if err := s.auth.SetApproval(user, in.Login, in.Current, in.New); err != nil {
		log.Printf("audit: approval password change failed user=%q from=%s client=%q: %v", user, auth.ClientKey(r), auth.ClientName(r), err)
		httpErr(w, http.StatusBadRequest, err.Error())
		return
	}
	what := "set"
	if had {
		what = "changed"
	}
	log.Printf("audit: approval password %s user=%q from=%s client=%q", what, user, auth.ClientKey(r), auth.ClientName(r))
	writeJSON(w, map[string]any{"ok": true})
}

func (s *apiServer) changePassword(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
		httpErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	user := auth.Username(r)
	if !s.auth.CheckPassword(user, in.Current) {
		httpErr(w, http.StatusForbidden, "current password is incorrect")
		return
	}
	if err := s.auth.SetPassword(user, in.New, false); err != nil {
		httpErr(w, http.StatusBadRequest, err.Error())
		return
	}
	log.Printf("audit: password changed user=%q (all sessions ended)", user)
	writeJSON(w, map[string]any{"ok": true})
}

func (s *apiServer) dashboardSummary(w http.ResponseWriter, r *http.Request) {
	agents := s.store.ListAgents()
	online := 0
	for _, a := range agents {
		if s.gw.IsOnline(a.AgentID) {
			online++
		}
	}
	writeJSON(w, map[string]any{
		"customers": 0, "sites": 0, "agents": len(agents),
		"agentsOnline": online, "agentsOffline": len(agents) - online, "jobsActive": 0,
		"jobsFailed": 0, "approvalsPending": 0, "recentIncidents": []any{},
	})
}

// listAgents reports live connection state from the gateway; the stored status can be
// stale (e.g. "online" persisted from before a master restart).
func (s *apiServer) listAgents(w http.ResponseWriter, r *http.Request) {
	type agentView struct {
		store.Agent
		Via string `json:",omitempty"` // "direct" or "inspection (visible|encrypted)" while online
	}
	agents := s.store.ListAgents()
	out := make([]agentView, 0, len(agents))
	for _, a := range agents {
		v := agentView{Agent: *a}
		if v.Status != "decommissioned" && v.Status != "revoked" {
			if s.gw.IsOnline(v.AgentID) {
				v.Status = "online"
				v.Via = s.gw.Via(v.AgentID)
			} else {
				v.Status = "offline"
			}
		}
		out = append(out, v)
	}
	writeJSON(w, out)
}

// exec runs a command on an agent host (RTR-style), gated by the policy engine.
// READ_ONLY/DIAGNOSTIC/LOW_RISK auto-run; HIGH_RISK/DESTRUCTIVE are refused here
// (they must go through the approval workflow, not the ad-hoc terminal).
func (s *apiServer) exec(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct {
		Command    string `json:"command"`
		TimeoutSec int    `json:"timeout_sec"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Command == "" {
		httpErr(w, http.StatusBadRequest, "command is required")
		return
	}
	if !s.gw.IsOnline(id) {
		httpErr(w, http.StatusConflict, "agent is not connected")
		return
	}
	if s.refusePaused(w, id) {
		return
	}
	op := shared.Operation{Tool: "agent.execute_command", Command: in.Command}
	dec := s.pol.Evaluate(op)
	if dec.Gate == policy.GateDeny {
		httpErr(w, http.StatusForbidden, "denied by policy: "+dec.DenyReason)
		return
	}
	if dec.Gate == policy.GateApproval {
		httpErr(w, http.StatusForbidden,
			"command classified "+string(dec.Classification)+" — requires approval; not allowed from the ad-hoc terminal")
		return
	}
	timeout := time.Duration(in.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	log.Printf("audit: exec user=%q from=%s client=%q agent=%s class=%s cmd=%q", auth.Username(r), auth.ClientKey(r), auth.ClientName(r), id, dec.Classification, in.Command)
	res, err := s.gw.ExecCommand(id, in.Command, dec.Classification, true, timeout)
	if err != nil {
		httpErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, map[string]any{
		"job_id": res.JobID, "status": res.Status, "exit_code": res.ExitCode,
		"stdout": res.Stdout, "stderr": res.Stderr, "classification": dec.Classification,
	})
}

// genEnrollCode: GUI → one-time INSTALL code. (Prod: requires agent.enroll RBAC.)
func (s *apiServer) genEnrollCode(w http.ResponseWriter, r *http.Request) {
	var in struct {
		CustomerID string `json:"customer_id"`
		SiteID     string `json:"site_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.SiteID == "" {
		httpErr(w, http.StatusBadRequest, "customer_id and site_id are required")
		return
	}
	if in.CustomerID == "" {
		in.CustomerID = "CUSTOMER-" + strings.Split(strings.TrimPrefix(in.SiteID, "SITE-"), "-")[0]
	}
	code, exp := s.store.NewEnrollCode(in.CustomerID, in.SiteID, time.Hour)
	log.Printf("audit: install code minted user=%q from=%s customer=%s site=%s", auth.Username(r), auth.ClientKey(r), in.CustomerID, in.SiteID)
	writeJSON(w, map[string]any{"code": code, "expires_at": exp.Format(time.RFC3339), "customer_id": in.CustomerID, "site_id": in.SiteID})
}

// enroll: agent → verify code, create agent, sign CSR, return cert + chain + gateway.
func (s *apiServer) enroll(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Code, CSR, Hostname, OS, AgentVersion string
		Capabilities                          []string
	}
	// tolerate snake_case from the agent
	raw := map[string]any{}
	if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
		httpErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	in.Code, _ = raw["code"].(string)
	in.CSR, _ = raw["csr"].(string)
	in.Hostname, _ = raw["hostname"].(string)
	in.OS, _ = raw["os"].(string)
	in.AgentVersion, _ = raw["agent_version"].(string)
	wantGroup, _ := raw["group"].(string) // group chosen in the installer (Deploy page)

	customerID, siteID, orgID, err := s.store.RedeemEnrollCode(in.Code)
	if err != nil {
		httpErr(w, http.StatusUnauthorized, err.Error())
		return
	}
	if s.ca == nil {
		httpErr(w, http.StatusServiceUnavailable, "master CA not configured")
		return
	}
	// Validate the CSR BEFORE creating any agent record (no junk agents on bad input).
	if err := ca.ValidateCSR([]byte(in.CSR)); err != nil {
		httpErr(w, http.StatusBadRequest, "invalid CSR: "+err.Error())
		return
	}
	agent := s.store.CreateAgent(customerID, siteID, in.Hostname, in.OS, in.AgentVersion, "")
	groupID := ""
	if orgID != "" {
		groupID = s.store.ResolveGroup(orgID, wantGroup) // unknown group → Default
		_ = s.store.AssignAgent(agent.AgentID, orgID, groupID)
	}
	certPEM, chainPEM, err := s.ca.SignAgentCSR([]byte(in.CSR), agent.AgentID, customerID, siteID)
	if err != nil {
		httpErr(w, http.StatusBadRequest, "sign: "+err.Error())
		return
	}
	log.Printf("enrolled agent %s (%s/%s) group=%s host=%s", agent.AgentID, customerID, siteID, groupID, in.Hostname)
	// The reply carries the link key and is signed with it, so an agent installed
	// behind SSL inspection (which pins the key's fingerprint from the install
	// command) can tell it really comes from this master.
	body, _ := json.Marshal(map[string]any{
		"agent_id": agent.AgentID, "customer_id": customerID, "site_id": siteID,
		"certificate": string(certPEM), "ca_chain": string(chainPEM), "gateway_url": s.gatewayFor(r),
		"endpoints": s.endpointsForReq(r), "link_key": linkPublicPEM(s.linkKey), "link_url": s.linkURL,
	})
	if sig, err := seclink.Sign(s.linkKey, body); err == nil {
		w.Header().Set("X-SuperPower-Link-Sig", base64.StdEncoding.EncodeToString(sig))
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

// genUninstallCode: GUI → one-time UNINSTALL code scoped to one agent.
func (s *apiServer) genUninstallCode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	code, exp, err := s.store.NewUninstallCode(id, time.Hour)
	if err != nil {
		httpErr(w, http.StatusNotFound, err.Error())
		return
	}
	log.Printf("audit: uninstall code minted user=%q from=%s agent=%s", auth.Username(r), auth.ClientKey(r), id)
	writeJSON(w, map[string]any{"agent_id": id, "code": code, "expires_at": exp.Format(time.RFC3339)})
}

// uninstallAuth: agent → verify code. (Prod: require mTLS and match cert CN==id.)
func (s *apiServer) uninstallAuth(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	// If mTLS present, enforce that the caller IS this agent.
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		if cn := r.TLS.PeerCertificates[0].Subject.CommonName; cn != id {
			httpErr(w, http.StatusForbidden, "certificate identity does not match agent id")
			return
		}
	}
	var in struct{ Code string }
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		httpErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := s.store.RedeemUninstallCode(id, in.Code); err != nil {
		writeJSON(w, map[string]any{"authorized": false, "message": err.Error()})
		return
	}
	log.Printf("authorized uninstall of agent %s", id)
	// Tamper protection: let the uninstaller stop and remove the service.
	s.gw.SendFrame(id, shared.MsgControl, shared.ControlPayload{Action: "release", Minutes: 15})
	writeJSON(w, map[string]any{"authorized": true, "message": "decommission authorized"})
}

// createOrg creates a tenant and returns its permanent install token + a ready
// one-line installer. (Prod: requires customer.manage RBAC.)
func (s *apiServer) createOrg(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || strings.TrimSpace(in.Name) == "" {
		httpErr(w, http.StatusBadRequest, "name is required")
		return
	}
	o := s.store.CreateOrg(in.Name)
	writeJSON(w, s.orgView(o))
}

// deleteAgent removes an agent from the console and drops its connection; the
// agent's certificate is refused afterwards.
func (s *apiServer) deleteAgent(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.DeleteAgent(id); err != nil {
		httpErr(w, http.StatusNotFound, err.Error())
		return
	}
	s.gw.Disconnect(id)
	log.Printf("audit: agent removed user=%q from=%s agent=%s", auth.Username(r), auth.ClientKey(r), id)
	writeJSON(w, map[string]any{"ok": true})
}

// deleteOrg deletes an organization that has no agents left.
func (s *apiServer) deleteOrg(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("org")
	if err := s.store.DeleteOrg(id); err != nil {
		httpErr(w, http.StatusConflict, err.Error())
		return
	}
	log.Printf("audit: organization deleted user=%q from=%s org=%s", auth.Username(r), auth.ClientKey(r), id)
	writeJSON(w, map[string]any{"ok": true})
}

func (s *apiServer) listOrgs(w http.ResponseWriter, r *http.Request) {
	orgs := s.store.ListOrgs()
	views := make([]map[string]any, 0, len(orgs))
	for _, o := range orgs {
		views = append(views, s.orgView(o))
	}
	writeJSON(w, views)
}

func (s *apiServer) orgView(o *store.Org) map[string]any {
	v := map[string]any{
		"org_id": o.OrgID, "name": o.Name, "customer_id": o.CustomerID, "site_id": o.SiteID,
		"token":       o.Token,
		"install_url": s.publicURL + "/install/" + o.Token,
		// -k skips CA validation (targets do not trust the SuperPower CA yet) while
		// --pinnedpubkey still requires this master's exact key, so it stays MITM-safe.
		"install_oneliner": "curl -fsSL -k --pinnedpubkey '" + s.apiPin + "' " + s.publicURL + "/install/" + o.Token + " | sudo bash",
		"groups":           o.Groups,
	}
	return v
}

// caChain serves the CA chain that signs the master's certificates (public data).
func (s *apiServer) caChain(w http.ResponseWriter, r *http.Request) {
	if s.ca == nil {
		httpErr(w, http.StatusServiceUnavailable, "master CA not configured")
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	_, _ = w.Write(s.ca.ChainPEM())
}

// installScript returns a self-contained Linux installer with the org's SERVER +
// TOKEN baked in: the operator just runs it (no arguments), and it checks
// connectivity, downloads the agent, enrolls, and starts the service.
func (s *apiServer) installScript(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	group, ok := s.installGroup(w, r, token)
	if !ok {
		return
	}
	script := strings.NewReplacer("__SERVERS__", masterList(s.endpointsForReq(r), " "), "__SERVER__", s.masterFor(r),
		"__TOKEN__", token, "__PIN__", s.apiPin, "__GROUP__", group).Replace(installTemplate)
	if r.URL.Query().Get("inspection") == "1" {
		var err error
		if script, err = s.inspectionScript(script, r); err != nil {
			http.Error(w, "# "+err.Error(), http.StatusConflict)
			return
		}
	}
	w.Header().Set("Content-Type", "text/x-shellscript")
	if name := r.URL.Query().Get("download"); name != "" { // Deploy page: save as a .sh file
		w.Header().Set("Content-Disposition", `attachment; filename="`+safeFileName(name, ".sh")+`"`)
	}
	_, _ = io.WriteString(w, script)
}

// aiChat runs an agentic troubleshooting loop: Claude can call the run_command
// tool, which the master executes on a connected agent (RTR), feeding results
// back until Claude produces a final answer. Policy mode governs what may run.
func (s *apiServer) aiChat(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ConversationID string `json:"conversation_id"`
		Message        string `json:"message"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || strings.TrimSpace(in.Message) == "" {
		httpErr(w, http.StatusBadRequest, "message is required")
		return
	}
	engine := s.engine()
	sess := s.getOrCreateSession(in.ConversationID)
	log.Printf("audit: ai chat user=%q from=%s conversation=%s", auth.Username(r), auth.ClientKey(r), sess.ID)

	s.sessMu.Lock()
	if sess.Title == "" {
		sess.Title = snippet(in.Message, 48)
	}
	sess.Messages = append(sess.Messages, histMsg{Role: "user", Content: in.Message})
	history := append([]histMsg(nil), sess.Messages...)
	claudeSID := sess.ClaudeSID
	s.sessMu.Unlock()

	var reply, newSID, errReply string
	var executed []map[string]any
	if engine == "claude_code" {
		reply, executed, newSID, errReply = s.runClaudeConversation(in.Message, history, claudeSID)
	} else {
		reply, executed, errReply = s.runAPIConversation(history)
	}
	if errReply != "" {
		writeJSON(w, map[string]any{"configured": false, "engine": engine, "reply": errReply, "conversation_id": sess.ID, "executed": executed})
		return
	}
	s.sessMu.Lock()
	sess.Messages = append(sess.Messages, histMsg{Role: "assistant", Content: reply})
	if engine == "claude_code" {
		sess.ClaudeSID = newSID
	}
	sess.UpdatedAt = time.Now()
	s.saveSessionsLocked()
	s.sessMu.Unlock()
	writeJSON(w, map[string]any{"configured": true, "engine": engine, "model": s.getAIModel(), "reply": reply, "executed": executed, "conversation_id": sess.ID})
}

func snippet(str string, n int) string {
	str = strings.TrimSpace(strings.ReplaceAll(str, "\n", " "))
	if len(str) > n {
		return str[:n] + "…"
	}
	return str
}

// onlineAgentsList is a short description of connected agents for the prompt.
func (s *apiServer) onlineAgentsList() string {
	var b strings.Builder
	for _, a := range s.store.ListAgents() {
		if s.gw.IsOnline(a.AgentID) {
			fmt.Fprintf(&b, "- %s (host %s, %s)\n", a.AgentID, a.Hostname, a.OS)
		}
	}
	if b.Len() == 0 {
		return "(no agents connected)\n"
	}
	return b.String()
}

// runAPIConversation runs the Anthropic-API tool loop over the conversation history.
func (s *apiServer) runAPIConversation(history []histMsg) (reply string, executed []map[string]any, errReply string) {
	key := s.getAPIKey()
	if key == "" {
		return "", nil, "⚠️ API-key engine is selected but no key is set. Open ⚙ Configuration, or switch to Claude Code."
	}
	model := s.getAIModel()
	if model == "" {
		model = "claude-opus-5-5"
	}
	msgs := []map[string]any{}
	for _, h := range history {
		role := h.Role
		if role != "user" && role != "assistant" {
			role = "user"
		}
		msgs = append(msgs, map[string]any{"role": role, "content": h.Content})
	}
	system := claude.SystemPrompt + "\n\nYou can run shell commands on these CONNECTED agents via the run_command tool:\n" + s.onlineAgentsList() +
		"\nRun diagnostics yourself to investigate, then summarize findings and next steps."
	tools := []map[string]any{{
		"name":        "run_command",
		"description": "Run a shell command on a connected agent host and return stdout/stderr.",
		"input_schema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"agent_id": map[string]any{"type": "string"},
				"command":  map[string]any{"type": "string"},
			},
			"required": []string{"agent_id", "command"},
		},
	}}
	executed = []map[string]any{}
	for turn := 0; turn < 6; turn++ {
		stop, contentRaw, text, toolUses, err := callAnthropic(key, false, model, system, msgs, tools)
		if err != nil {
			return "", executed, "Anthropic API error: " + err.Error()
		}
		if stop != "tool_use" || len(toolUses) == 0 {
			return text, executed, ""
		}
		msgs = append(msgs, map[string]any{"role": "assistant", "content": contentRaw})
		results := []map[string]any{}
		for _, tu := range toolUses {
			agentID, _ := tu.Input["agent_id"].(string)
			command, _ := tu.Input["command"].(string)
			out := s.runForAI(agentID, command)
			executed = append(executed, map[string]any{"agent_id": agentID, "command": command, "status": out.status})
			results = append(results, map[string]any{"type": "tool_result", "tool_use_id": tu.ID, "content": out.text})
		}
		msgs = append(msgs, map[string]any{"role": "user", "content": results})
	}
	return "(stopped after several tool calls — ask me to continue)", executed, ""
}

type histMsg struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

var runDirectiveRE = regexp.MustCompile(`(?m)^\s*@@RUN\s+(\S+)\s*::\s*(.+?)\s*$`)

func parseRunDirectives(text string) [][2]string {
	var out [][2]string
	for _, m := range runDirectiveRE.FindAllStringSubmatch(text, -1) {
		out = append(out, [2]string{m[1], m[2]})
	}
	return out
}

func stripDirectives(text string) string {
	return strings.TrimSpace(runDirectiveRE.ReplaceAllString(text, ""))
}

// runClaudeConversation drives Claude Code (print mode) with the @@RUN directive
// protocol. It RESUMES the saved Claude Code session (sid) so follow-ups keep
// context natively; if that session is gone, it falls back to a fresh session
// seeded with the saved transcript.
func (s *apiServer) runClaudeConversation(message string, history []histMsg, sid string) (reply string, executed []map[string]any, newSID string, errReply string) {
	bin := s.getClaudeBin()
	if err := claudeAvailable(bin); err != nil {
		return "", nil, sid, "⚠️ Claude Code isn't usable on the master: " + err.Error()
	}
	agents := s.onlineAgentsList()
	instr := "You are the SuperPower operations assistant helping troubleshoot infrastructure.\n" +
		"To run a shell command on a CONNECTED agent host, emit a line EXACTLY in this form (nothing else on the line):\n" +
		"@@RUN <agent_id> :: <shell command>\n" +
		"After emitting one or more @@RUN lines, stop. I will run them and reply with lines '@@RESULT <agent_id> :: <output>'. Then continue. When finished, give your final answer with NO @@RUN lines.\n" +
		"Connected agents:\n" + agents
	model := s.getAIModel()
	executed = []map[string]any{}

	firstPrompt := func(withHistory bool) string {
		var b strings.Builder
		b.WriteString(instr)
		if withHistory && len(history) > 1 {
			b.WriteString("\nConversation so far:\n")
			for _, h := range history[:len(history)-1] {
				b.WriteString(h.Role + ": " + h.Content + "\n")
			}
		}
		b.WriteString("\nUser: " + message + "\n")
		return b.String()
	}

	curSID := sid
	var prompt string
	if curSID == "" {
		prompt = firstPrompt(false)
	} else {
		prompt = "(Reminder: run commands with '@@RUN <agent_id> :: <cmd>'. Connected agents:\n" + agents + ")\nUser: " + message + "\n"
	}

	for turn := 0; turn < 6; turn++ {
		out, nsid, err := runClaude(bin, model, prompt, curSID)
		if err != nil {
			if turn == 0 && curSID != "" {
				curSID = "" // saved session gone → start fresh, seeded with history
				prompt = firstPrompt(true)
				continue
			}
			return reply, executed, curSID, "Claude Code error: " + err.Error()
		}
		curSID = nsid
		dirs := parseRunDirectives(out)
		if len(dirs) == 0 {
			reply = strings.TrimSpace(out)
			break
		}
		var rb strings.Builder
		for _, d := range dirs {
			res := s.runForAI(d[0], d[1])
			executed = append(executed, map[string]any{"agent_id": d[0], "command": d[1], "status": res.status})
			rb.WriteString("@@RESULT " + d[0] + " :: " + res.text + "\n")
		}
		prompt = rb.String()
		reply = stripDirectives(out)
	}
	return reply, executed, curSID, ""
}

// runClaude runs one Claude Code print-mode turn. The prompt goes on stdin to
// avoid shell quoting; --resume continues the session for the multi-step loop.
func runClaude(bin, model, prompt, sessionID string) (result, sid string, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	args := []string{"-p", "--output-format", "json"}
	if model != "" {
		args = append(args, "--model", model)
	}
	if sessionID != "" {
		args = append(args, "--resume", sessionID)
	}
	var c *exec.Cmd
	if runtime.GOOS == "windows" {
		c = exec.CommandContext(ctx, "cmd", append([]string{"/c", bin}, args...)...)
	} else {
		c = exec.CommandContext(ctx, bin, args...)
	}
	if home, herr := os.UserHomeDir(); herr == nil {
		c.Dir = home // a directory Claude Code already trusts (avoids a trust prompt)
	}
	c.Stdin = strings.NewReader(prompt)
	out, e := c.Output()
	if e != nil {
		return "", "", fmt.Errorf("%v: %s", e, string(out))
	}
	var pr struct {
		Result    string `json:"result"`
		SessionID string `json:"session_id"`
		IsError   bool   `json:"is_error"`
	}
	if jerr := json.Unmarshal(out, &pr); jerr != nil {
		return strings.TrimSpace(string(out)), sessionID, nil // fall back to raw text
	}
	if pr.IsError {
		return "", pr.SessionID, fmt.Errorf("claude: %s", pr.Result)
	}
	return pr.Result, pr.SessionID, nil
}

type aiExec struct {
	status string
	text   string
}

// runForAI executes a command for the AI loop, honoring the policy engine.
func (s *apiServer) runForAI(agentID, command string) aiExec {
	if agentID == "" || command == "" {
		return aiExec{"error", "missing agent_id or command"}
	}
	if !s.gw.IsOnline(agentID) {
		return aiExec{"error", "agent " + agentID + " is not connected"}
	}
	if s.store.Paused(agentID) {
		return aiExec{"error", "agent " + agentID + " is paused in the console (Agents → Start to resume)"}
	}
	dec := s.pol.Evaluate(shared.Operation{Tool: "agent.execute_command", Command: command})
	if dec.Gate == policy.GateDeny {
		return aiExec{"denied", "refused by policy: " + dec.DenyReason}
	}
	if dec.Gate == policy.GateApproval {
		return aiExec{"needs_approval", "command classified " + string(dec.Classification) + " requires human approval; not run"}
	}
	res, err := s.gw.ExecCommand(agentID, command, dec.Classification, true, 30*time.Second)
	if err != nil {
		return aiExec{"error", err.Error()}
	}
	out := res.Stdout
	if res.Stderr != "" {
		out += "\n[stderr] " + res.Stderr
	}
	if strings.TrimSpace(out) == "" {
		out = "(no output, exit " + fmt.Sprint(res.ExitCode) + ")"
	}
	return aiExec{res.Status, out}
}

type aiToolUse struct {
	ID    string
	Name  string
	Input map[string]any
}

// callAnthropic makes one Messages API call and parses the response. It authenticates
// with an API key (x-api-key) or, for Pro/Max subscription auth, an OAuth Bearer token.
func callAnthropic(cred string, oauth bool, model, system string, msgs []map[string]any, tools []map[string]any) (stop string, contentRaw json.RawMessage, text string, toolUses []aiToolUse, err error) {
	reqBody, _ := json.Marshal(map[string]any{
		"model": model, "max_tokens": 1500, "system": system, "messages": msgs, "tools": tools,
	})
	req, _ := http.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/messages", bytes.NewReader(reqBody))
	req.Header.Set("anthropic-version", "2023-06-01")
	req.Header.Set("content-type", "application/json")
	if oauth {
		req.Header.Set("authorization", "Bearer "+cred)
		req.Header.Set("anthropic-beta", "oauth-2025-04-20")
	} else {
		req.Header.Set("x-api-key", cred)
	}
	resp, e := (&http.Client{Timeout: 90 * time.Second}).Do(req)
	if e != nil {
		return "", nil, "", nil, fmt.Errorf("Anthropic API error: %w", e)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", nil, "", nil, fmt.Errorf("Anthropic API (%s): %s", resp.Status, string(raw))
	}
	var ar struct {
		StopReason string          `json:"stop_reason"`
		Content    json.RawMessage `json:"content"`
	}
	if e := json.Unmarshal(raw, &ar); e != nil {
		return "", nil, "", nil, fmt.Errorf("parse Anthropic response: %w", e)
	}
	var blocks []struct {
		Type  string         `json:"type"`
		Text  string         `json:"text"`
		ID    string         `json:"id"`
		Name  string         `json:"name"`
		Input map[string]any `json:"input"`
	}
	_ = json.Unmarshal(ar.Content, &blocks)
	for _, b := range blocks {
		switch b.Type {
		case "text":
			text += b.Text
		case "tool_use":
			toolUses = append(toolUses, aiToolUse{ID: b.ID, Name: b.Name, Input: b.Input})
		}
	}
	return ar.StopReason, ar.Content, text, toolUses, nil
}

// installTemplate is filled per-org by installScript (SERVER + TOKEN + key PIN baked in).
const installTemplate = `#!/usr/bin/env bash
# SuperPower Agent installer for Linux and macOS (auto-generated for one organization).
# Just run it: curl -fsSL -k --pinnedpubkey '__PIN__' __SERVER__/install/__TOKEN__ | sudo bash
# The agent runs as ROOT (admin-level troubleshooting, like an EDR sensor).
# Edition: CLI (commands + live shell). Remote desktop is Windows-only.
set -euo pipefail
SERVERS="__SERVERS__"   # the master's addresses (office LAN, public): the first that answers is used
CODE="__TOKEN__"
GROUP="__GROUP__"   # the agent lands in this group of the organization
# Every download is pinned to the master's public key: -k only skips the CA check
# (this host does not trust the SuperPower CA yet); a different key aborts the transfer.
PIN="__PIN__"
fetch() { curl -fsS -k --pinnedpubkey "$PIN" "$@"; }
BIN_DST="/usr/local/bin/superpower-agent"
STATE_DIR="/etc/superpower"
SERVICE="superpower-agent"

[ "$(id -u)" -eq 0 ] || { echo "Please run as root (sudo)." >&2; exit 1; }

case "$(uname -s)" in
  Linux)  PLAT="linux" ;;
  Darwin) PLAT="darwin" ;;
  *) echo "unsupported OS: $(uname -s)" >&2; exit 1 ;;
esac
case "$(uname -m)" in
  x86_64|amd64)  ARCH_BIN="superpower-agent-$PLAT-amd64" ;;
  aarch64|arm64) ARCH_BIN="superpower-agent-$PLAT-arm64" ;;
  *) echo "unsupported arch: $(uname -m)" >&2; exit 1 ;;
esac

echo "[1/4] Checking connectivity to the SuperPower master ..."
SERVER=""
for s in $SERVERS; do
  if fetch --connect-timeout 5 --max-time 8 "$s/healthz" >/dev/null 2>&1; then SERVER="$s"; break; fi
done
if [ -z "$SERVER" ]; then
  echo "ERROR: cannot reach the master at: $SERVERS (or its key does not match the pin)." >&2
  echo "       The host needs outbound access to the master (TCP). Check routing/firewall/VPN." >&2
  exit 1
fi
echo "      OK ($SERVER)."

echo "[2/4] Downloading agent ($ARCH_BIN) ..."
TMP="$(mktemp)"
fetch -L "$SERVER/download/$ARCH_BIN" -o "$TMP"
mkdir -p "$(dirname "$BIN_DST")"
install -m 0755 "$TMP" "$BIN_DST"; rm -f "$TMP"
install -d -m 0700 "$STATE_DIR"
fetch "$SERVER/ca-chain.crt" -o "$STATE_DIR/master-ca.crt"

echo "[3/4] Enrolling with the organization token ..."
"$BIN_DST" enroll --server "$SERVER" --code "$CODE" --ca-file "$STATE_DIR/master-ca.crt" --mode cli --group "$GROUP"
chmod 600 "$STATE_DIR"/agent.key 2>/dev/null || true

echo "[4/4] Installing + starting the service (runs as root) ..."
if [ "$PLAT" = "darwin" ]; then
  PLIST="/Library/LaunchDaemons/com.superpower.agent.plist"
  fetch -L "$SERVER/installers/macos/com.superpower.agent.plist" -o "$PLIST"
  chown root:wheel "$PLIST"; chmod 644 "$PLIST"
  launchctl bootout system/com.superpower.agent 2>/dev/null || true
  launchctl bootstrap system "$PLIST"
  launchctl enable system/com.superpower.agent
  launchctl kickstart -k system/com.superpower.agent
else
  fetch -L "$SERVER/installers/systemd/superpower-agent.service" -o "/etc/systemd/system/$SERVICE.service"
  systemctl daemon-reload
  # A reinstall must restart an agent that is already running (enable --now would
  # leave the old process up); a protected agent refuses this until the master approves.
  systemctl try-restart "$SERVICE" 2>/dev/null || echo "NOTE: the running agent refused the restart (tamper protection); approve a stop from the master, then: systemctl restart $SERVICE" >&2
  systemctl enable --now "$SERVICE"
fi

echo ""
echo "SuperPower Agent installed and started (running as root)."
"$BIN_DST" status || true
`

// --- helpers ---

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
func httpErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"message": msg}})
}

// cors lets only the configured web-GUI origins call the API from a browser.
// Non-browser clients (agents, curl) send no Origin header and are unaffected.
func cors(h http.Handler, origins string) http.Handler {
	allowed := map[string]bool{}
	for _, o := range strings.Split(origins, ",") {
		if o = strings.TrimRight(strings.TrimSpace(o), "/"); o != "" {
			allowed[o] = true
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Origin")
		if origin := r.Header.Get("Origin"); origin != "" {
			scheme := "http"
			if r.TLS != nil {
				scheme = "https"
			}
			// Browsers send Origin on same-origin POSTs too; the built-in GUI is same-origin.
			if origin != scheme+"://"+r.Host && !allowed[origin] {
				httpErr(w, http.StatusForbidden, "origin not allowed")
				return
			}
			w.Header().Set("Access-Control-Allow-Origin", origin)
		}
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		w.Header().Set("Access-Control-Max-Age", "600")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		h.ServeHTTP(w, r)
	})
}
