// Command superpower-agent is the SuperPower Endpoint Agent: a lightweight, signed,
// cross-platform binary that lives inside a customer site, dials OUT to the
// Master on 443 over WSS/mTLS, and runs Master-dispatched commands on the host
// and on in-site infrastructure (SSH/WinRM/API) — the way a CrowdStrike Falcon
// sensor runs Real Time Response (RTR) commands, but for security-ops tooling.
//
// It contains NO Claude/LLM logic and makes no decisions of its own: every
// command is classified, policy-gated, and (for high-risk/destructive actions)
// human-approved on the Master before it reaches the host.
//
// Two CLI faces:
//
//   - LOCAL management CLI (this binary's subcommands) — like `falconctl`.
//
//   - REMOTE command channel — the Master sends commands that run here (RTR-style).
//
//     superpower-agent enroll     --server https://master --code  <INSTALL_CODE> [--mode cli|desktop]
//     superpower-agent install    --server https://master --code  <CODE> --pin <PIN> --mode cli|desktop  (Windows)
//     superpower-agent run        [--server wss://master/agent]
//     superpower-agent status
//     superpower-agent diagnose
//     superpower-agent uninstall  --code <UNINSTALL_CODE>
//     superpower-agent version
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"

	"superpower/agent/internal/config"
	"superpower/agent/internal/desktop"
	"superpower/agent/internal/enroll"
	"superpower/agent/internal/executor"
	"superpower/agent/internal/health"
	"superpower/agent/internal/protect"
	"superpower/agent/internal/transport"
	"superpower/agent/internal/uninstall"
	"superpower/agent/internal/update"
	"superpower/master/shared"
)

// version is overridden at build time via -ldflags "-X main.version=...".
var version = config.Version

func main() {
	// Started by the Windows Service Control Manager: run the agent loop as a service.
	if runAsService(runAgent) {
		return
	}
	if len(os.Args) < 2 {
		// Double-clicked on Windows: guided setup. Elsewhere: usage.
		if setupWizard() {
			return
		}
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "enroll":
		err = cmdEnroll(os.Args[2:])
	case "install":
		err = cmdInstall(os.Args[2:])
	case "setup":
		setupWizardElevated(hasQuiet(os.Args[2:]))
		return
	case "/quiet", "--quiet", "-quiet", "/S", "/silent": // pre-configured exe from a deployment tool (GPO, Intune, RMM)
		setupWizardElevated(true)
		return
	case "desktop-helper":
		err = desktop.RunHelper()
	case "run":
		err = cmdRun(os.Args[2:])
	case "status":
		err = cmdStatus(os.Args[2:])
	case "diagnose":
		err = cmdDiagnose(os.Args[2:])
	case "uninstall":
		err = cmdUninstall(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Printf("%s %s (%s)\n", config.Product, version, runtimeInfo())
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `%s %s — %s

Usage:
  superpower-agent <command> [flags]

Commands:
  enroll     Join the fleet using a one-time INSTALL CODE from the Master GUI.
  install    (Windows) Copy the agent to Program Files, enroll, and start the service.
             Run with no arguments (double-click) for a guided setup.
  run        Open the persistent WSS/mTLS connection and run dispatched commands.
  status     Show enrollment + connection identity.
  diagnose   Run local self-tests and print a structured JSON report (no master needed).
  uninstall  Authorized decommission using a one-time UNINSTALL CODE from the Master GUI.
  version    Print version.

Editions (chosen at install time with --mode):
  cli        Commands + live interactive shell (Windows, Linux, macOS).
  desktop    CLI plus remote desktop (Windows only).

Examples:
  superpower-agent enroll --server https://master.example.com --code 8F3K-Q2TP-77AZ
  superpower-agent install --server https://master.example.com --code <TOKEN> --pin sha256//... --mode desktop
  superpower-agent run
  superpower-agent uninstall --code 2210-UNX9-TKLM
`, config.Product, version, config.ServiceDesc)
}

// cmdEnroll: join the fleet. Prompts for the code if not supplied.
func cmdEnroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	server := fs.String("server", "", "Master base URL, e.g. https://master.example.com")
	code := fs.String("code", "", "one-time INSTALL CODE from the Master GUI → Agents → Enroll")
	caFile := fs.String("ca-file", "", "PEM CA chain to verify an HTTPS master signed by a private CA (the generated installer passes it)")
	pin := fs.String("pin", "", "or: the master's key pin (sha256//...), shown in the Master GUI installers")
	mode := fs.String("mode", "cli", "edition: cli (commands + shell) or desktop (adds remote desktop; Windows only)")
	group := fs.String("group", "", "organization group to join (from the Deploy page); empty = Default")
	inspection := fs.Bool("inspection", false, "this network decrypts TLS (SSL deep inspection): connect through the master's inspection-compatible address")
	linkPin := fs.String("link-pin", "", "with --inspection: fingerprint of the master link key (sha256//..., from the Deploy page)")
	privacy := fs.String("privacy", "encrypted", "on the link: encrypted (default) or visible (the customer's inspection can read, nobody can alter)")
	proxy := fs.String("proxy", "", "outbound proxy, e.g. http://proxy.example:8080 (default: HTTPS_PROXY)")
	trustCA := fs.String("trust-ca", "", "extra CA file to trust for the inspection hop (if the inspection CA is not in the system store)")
	_ = fs.Parse(args)
	if *server == "" {
		return fmt.Errorf("--server is required")
	}
	features, err := modeFeatures(*mode)
	if err != nil {
		return err
	}
	c := strings.TrimSpace(*code)
	if c == "" {
		c = prompt("Enter the INSTALL CODE from the Master GUI: ")
	}
	fmt.Printf("Enrolling %s with %s ...\n", config.Product, *server)
	if err := enroll.Run(*server, c, enroll.Options{CAFile: *caFile, Pin: *pin, Features: features, Group: *group,
		Inspection: *inspection, LinkPin: *linkPin, Privacy: *privacy, Proxy: *proxy, TrustCA: *trustCA}); err != nil {
		return err
	}
	cfg, _ := config.Load()
	fmt.Printf("Enrolled successfully as %s (site %s, customer %s, edition %s).\n", cfg.AgentID, cfg.SiteID, cfg.CustomerID, cfg.Edition())
	fmt.Println("Start the agent with:  superpower-agent run   (or via the SuperPower Agent service)")
	return nil
}

// cmdRun: the long-running connection + command loop.
func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	server := fs.String("server", "", "gateway WSS URL (defaults to the enrolled gateway_url)")
	_ = fs.Parse(args)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() { <-sig; fmt.Println("shutting down ..."); cancel() }()
	return runAgent(ctx, *server)
}

// runAgent is the connection loop shared by `run` and the Windows service.
func runAgent(ctx context.Context, server string) error {
	update.Startup() // first: a pending self-update rolls back if it keeps failing
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("not enrolled — run `superpower-agent enroll` first: %w", err)
	}
	gw := cfg.GatewayURL
	if server != "" {
		gw = server
	}
	client, err := transport.New(gw, executor.Run)
	if err != nil {
		return err
	}
	protect.Lock("agent started") // no-op unless running as the installed service
	log.Printf("%s %s (%s edition) connecting to %s as %s ...", config.Product, version, cfg.Edition(), gw, cfg.AgentID)
	client.Run(ctx) // blocks: connect, register, heartbeat, run commands, reconnect w/ backoff
	return nil
}

// modeFeatures maps the --mode edition to install-time features.
func modeFeatures(mode string) ([]string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "cli":
		return nil, nil
	case "desktop", "cli+desktop", "rd":
		if runtime.GOOS != "windows" {
			return nil, fmt.Errorf("--mode desktop (remote desktop) is only available on Windows; use --mode cli")
		}
		return []string{"desktop"}, nil
	}
	return nil, fmt.Errorf("--mode must be cli or desktop")
}

// cmdStatus: print identity + enrollment state.
func cmdStatus(_ []string) error {
	cfg, err := config.Load()
	if err != nil {
		fmt.Println("Status: NOT ENROLLED")
		return nil
	}
	out, _ := json.MarshalIndent(map[string]any{
		"product": config.Product, "version": version,
		"agent_id": cfg.AgentID, "site_id": cfg.SiteID, "customer_id": cfg.CustomerID,
		"edition": cfg.Edition(), "features": cfg.EnabledFeatures(),
		"master_url": cfg.MasterURL, "gateway_url": cfg.GatewayURL,
		"cert_present": fileExists(config.CertPath()),
		"state_dir":    config.StateDir(),
	}, "", "  ")
	fmt.Println(string(out))
	return nil
}

// cmdDiagnose: run local self-tests and print a structured report. Works without
// a master — useful right after install to prove the host is operable.
func cmdDiagnose(_ []string) error {
	report := map[string]any{
		"product": config.Product, "version": version, "host": hostname(),
		"os": runtimeInfo(), "uptime_sec": health.UptimeSeconds(),
		"capabilities": config.Capabilities(), "goroutines": health.GoRoutines(),
	}
	// Run a couple of harmless local diagnostics through the same executor the
	// Master uses (RTR-style), so the output format matches production jobs.
	var cmd string
	if os.PathSeparator == '\\' {
		cmd = "Get-Date; Get-Service | Select-Object -First 1"
	} else {
		cmd = "uname -a; uptime"
	}
	res := executor.Run(context.Background(), shared.JobRequest{
		JobID:       "DIAG-local",
		Operation:   shared.Operation{Tool: "agent.execute_command", Command: cmd, Classification: shared.ClassDiagnostic, TimeoutSec: 15},
		Constraints: shared.Constraints{MaxOutputBytes: 64 * 1024},
	})
	report["selftest"] = map[string]any{"status": res.Status, "exit_code": res.ExitCode, "stdout": res.Stdout, "stderr": res.Stderr}
	out, _ := json.MarshalIndent(report, "", "  ")
	fmt.Println(string(out))
	return nil
}

// cmdUninstall: authorized decommission. Prompts for the code if not supplied.
func cmdUninstall(args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ExitOnError)
	code := fs.String("code", "", "one-time UNINSTALL CODE from the Master GUI → Agents → Decommission")
	removeState := fs.Bool("remove-state", false, "also delete local cert/config after authorization")
	_ = fs.Parse(args)
	c := strings.TrimSpace(*code)
	if c == "" {
		c = prompt("Enter the UNINSTALL CODE from the Master GUI: ")
	}
	fmt.Println("Requesting uninstall authorization from the Master ...")
	if err := uninstall.Authorize(c); err != nil {
		return fmt.Errorf("DENIED: %w", err)
	}
	fmt.Println("Uninstall AUTHORIZED by the Master. Agent marked decommissioned.")
	if err := protect.ReleaseForUninstall(); err != nil {
		return fmt.Errorf("authorized, but could not lift tamper protection: %w", err)
	}
	if err := stopAndRemoveService(); err != nil {
		return fmt.Errorf("authorized, but failed to remove the service: %w", err)
	}
	if *removeState {
		if err := uninstall.RemoveState(); err != nil {
			return fmt.Errorf("authorized, but failed to remove state: %w", err)
		}
		fmt.Println("Local state removed.")
	}
	// The platform uninstaller (PowerShell / systemd) removes the service next.
	return nil
}

// --- helpers ---

func prompt(msg string) string {
	fmt.Print(msg)
	s := bufio.NewScanner(os.Stdin)
	if s.Scan() {
		return strings.TrimSpace(s.Text())
	}
	return ""
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }
func hostname() string         { h, _ := os.Hostname(); return h }
func runtimeInfo() string      { return fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH) }

// hasQuiet reports a silent-install switch (setup /quiet).
func hasQuiet(args []string) bool {
	for _, a := range args {
		switch strings.ToLower(a) {
		case "/quiet", "--quiet", "-quiet", "/s", "/silent":
			return true
		}
	}
	return false
}
