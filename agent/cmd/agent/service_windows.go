//go:build windows

package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"superpower/agent/internal/config"
	"superpower/agent/internal/desktop"
	"superpower/agent/internal/enroll"
	"superpower/agent/internal/protect"
)

const installDir = `C:\Program Files\SuperPower\Agent`

// runAsService runs the agent under the Service Control Manager. It returns
// false when the process was not started as a service.
func runAsService(run func(ctx context.Context, server string) error) bool {
	isService, err := svc.IsWindowsService()
	if err != nil || !isService {
		return false
	}
	logToFile()
	desktop.SetServiceMode(true)
	protect.SetServiceMode(true)
	if err := svc.Run(config.ServiceName, &agentService{run: run}); err != nil {
		log.Printf("service failed: %v", err)
	}
	return true
}

type agentService struct {
	run func(ctx context.Context, server string) error
}

func (a *agentService) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	protect.StartMarker() // reports if the previous run was killed
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- a.run(ctx, "") }()
	// Tamper protection: Stop is not accepted unless the master approved it
	// (Windows shutdown is always accepted).
	accepts := svc.AcceptShutdown
	status <- svc.Status{State: svc.Running, Accepts: accepts}
	stop := func() (bool, uint32) {
		protect.CleanExit()
		status <- svc.Status{State: svc.StopPending}
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
		}
		return false, 0
	}
	for {
		select {
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop:
				if accepts&svc.AcceptStop == 0 {
					log.Printf("protection: local stop request refused (needs approval in SuperPower)")
					continue
				}
				return stop()
			case svc.Shutdown:
				return stop()
			}
		case ev := <-protect.Events:
			switch ev {
			case protect.AllowStop:
				accepts = svc.AcceptStop | svc.AcceptShutdown
			case protect.DenyStop:
				accepts = svc.AcceptShutdown
			case protect.StopNow:
				return stop()
			}
			status <- svc.Status{State: svc.Running, Accepts: accepts}
		case err := <-done:
			if err != nil {
				log.Printf("agent stopped: %v", err)
				return false, 1 // non-zero: the recovery policy restarts the service
			}
			return false, 0
		}
	}
}

// logToFile sends the service log to agent.log in the state directory (a
// service has no console). The previous log is kept as agent.log.1 past 10 MB.
func logToFile() {
	_ = os.MkdirAll(config.StateDir(), 0o700)
	p := filepath.Join(config.StateDir(), "agent.log")
	if st, err := os.Stat(p); err == nil && st.Size() > 10<<20 {
		_ = os.Rename(p, p+".1")
	}
	if f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		log.SetOutput(f)
	}
}

func isElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

// cmdInstall copies this exe to Program Files, enrolls, locks down the state
// directory and registers + starts the SuperPowerAgent service.
func cmdInstall(args []string) error {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	server := fs.String("server", "", "Master base URL, e.g. https://192.168.1.100:9443")
	code := fs.String("code", "", "organization install token or one-time INSTALL CODE")
	pin := fs.String("pin", "", "master key pin (sha256//...), shown in the Master GUI")
	caFile := fs.String("ca-file", "", "or: PEM CA chain that verifies the master")
	mode := fs.String("mode", "cli", "edition: cli (commands + shell) or desktop (adds remote desktop)")
	group := fs.String("group", "", "organization group to join; empty = Default")
	inspection := fs.Bool("inspection", false, "this network decrypts TLS (SSL deep inspection): use the master's inspection-compatible address")
	linkPin := fs.String("link-pin", "", "with --inspection: fingerprint of the master link key (sha256//..., from the Deploy page)")
	privacy := fs.String("privacy", "encrypted", "on the link: encrypted (default) or visible")
	proxy := fs.String("proxy", "", "outbound proxy, e.g. http://proxy.example:8080")
	trustCA := fs.String("trust-ca", "", "extra CA file to trust for the inspection hop")
	_ = fs.Parse(args)
	if *server == "" || *code == "" {
		return fmt.Errorf("--server and --code are required")
	}
	if *pin == "" && *caFile == "" && !*inspection {
		return fmt.Errorf("--pin (or --ca-file, or --inspection with --link-pin) is required so the master's identity is verified")
	}
	return install(*server, *code, *mode, *group, enroll.Options{CAFile: *caFile, Pin: *pin,
		Inspection: *inspection, LinkPin: *linkPin, Privacy: *privacy, Proxy: *proxy, TrustCA: *trustCA})
}

func install(server, code, mode, group string, eo enroll.Options) error {
	if !isElevated() {
		return fmt.Errorf("run this from an elevated (Administrator) prompt")
	}
	features, err := modeFeatures(mode)
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("open service manager: %w", err)
	}
	defer m.Disconnect()

	fmt.Println("[1/4] Removing any previous SuperPower Agent service ...")
	if err := removeService(m); err != nil {
		return err
	}

	fmt.Println("[2/4] Copying the agent to " + installDir + " ...")
	dst := filepath.Join(installDir, "superpower-agent.exe")
	if err := copySelf(dst); err != nil {
		return err
	}

	fmt.Printf("[3/4] Enrolling with %s (edition: %s) ...\n", server, editionName(features))
	eo.Features, eo.Group = features, group
	if err := enroll.Run(server, code, eo); err != nil {
		return err
	}
	// Certificate + key: SYSTEM and Administrators only.
	if out, err := exec.Command("icacls", config.StateDir(), "/inheritance:r", "/grant:r",
		"SYSTEM:(OI)(CI)F", "Administrators:(OI)(CI)F").CombinedOutput(); err != nil {
		return fmt.Errorf("secure %s: %v: %s", config.StateDir(), err, out)
	}

	fmt.Println("[4/4] Registering and starting the service ...")
	s, err := m.CreateService(config.ServiceName, dst, mgr.Config{
		DisplayName: "SuperPower Endpoint Agent",
		Description: config.ServiceDesc + " Edition: " + editionName(features) + ".",
		StartType:   mgr.StartAutomatic,
	}, "run")
	if err != nil {
		return fmt.Errorf("create service: %w", err)
	}
	defer s.Close()
	restart := mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: 5 * time.Second}
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{restart, restart, restart}, 86400)
	if err := s.Start(); err != nil {
		return fmt.Errorf("start service: %w", err)
	}
	cfg, _ := config.Load()
	fmt.Printf("\nSuperPower Agent installed: %s, edition %s, service %s running.\n", cfg.AgentID, cfg.Edition(), config.ServiceName)
	return nil
}

var errProtected = errors.New("the agent is tamper-protected: in SuperPower click “Allow local stop” for this agent (or use an uninstall code), then retry")

func editionName(features []string) string {
	return (&config.AgentConfig{Features: features}).Edition()
}

// removeService stops and deletes an existing service and waits until it is gone.
func removeService(m *mgr.Mgr) error {
	s, err := m.OpenService(config.ServiceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil // not installed
	}
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return errProtected
	}
	if err != nil {
		return err
	}
	if st, err := s.Query(); err == nil && st.State != svc.Stopped {
		_, _ = s.Control(svc.Stop)
		for i := 0; i < 30; i++ {
			if st, err := s.Query(); err != nil || st.State == svc.Stopped {
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
	}
	err = s.Delete()
	s.Close()
	if err != nil {
		return fmt.Errorf("delete old service: %w", err)
	}
	for i := 0; i < 20; i++ {
		s, err := m.OpenService(config.ServiceName)
		if err != nil {
			return nil
		}
		s.Close()
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("old service is still being removed; close the Services window and retry")
}

// stopAndRemoveService removes the SuperPowerAgent service after an authorized uninstall.
func stopAndRemoveService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	// The master pushes "release" to the running agent when it authorizes the
	// uninstall; give the agent a moment to lift its protection.
	err = removeService(m)
	for i := 0; i < 30 && errors.Is(err, errProtected); i++ {
		time.Sleep(time.Second)
		err = removeService(m)
	}
	if err != nil {
		return err
	}
	fmt.Println("Service " + config.ServiceName + " removed. Files remain in " + installDir + ".")
	return nil
}

// copySelf installs this executable at dst (no-op when already running from there).
func copySelf(dst string) error {
	src, err := os.Executable()
	if err != nil {
		return err
	}
	if strings.EqualFold(filepath.Clean(src), filepath.Clean(dst)) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

// --- double-click setup ---

// setupKey holds install settings: from a pasted "Windows setup key", or
// appended to a pre-configured exe downloaded from the Deploy page.
type setupKey struct {
	Server    string `json:"s"`
	Code      string `json:"c"`
	Pin       string `json:"p"`
	Group     string `json:"g,omitempty"`
	Mode      string `json:"m,omitempty"`
	OrgName   string `json:"org,omitempty"`
	GroupName string `json:"group,omitempty"`
	// Universal install (master with a link address): enroll through it, checking
	// the master's link key fingerprint — works with or without SSL inspection.
	LinkBase string `json:"lu,omitempty"`
	LinkPin  string `json:"lp,omitempty"`
	Privacy  string `json:"pr,omitempty"`
}

// enrollOptions picks how the pre-configured exe checks the master.
func (k setupKey) enrollOptions() (server string, eo enroll.Options) {
	if k.LinkBase != "" && k.LinkPin != "" {
		return k.LinkBase, enroll.Options{Inspection: true, LinkPin: k.LinkPin, Privacy: k.Privacy}
	}
	return k.Server, enroll.Options{Pin: k.Pin}
}

const exeOverlayMagic = "TSPCFG1!"

// embeddedSetup reads the settings block the master appends to a pre-configured
// exe: <exe> <JSON> <uint32 length, big-endian> "TSPCFG1!".
func embeddedSetup() (setupKey, bool) {
	exe, err := os.Executable()
	if err != nil {
		return setupKey{}, false
	}
	return readSetupOverlay(exe)
}

func readSetupOverlay(path string) (setupKey, bool) {
	var k setupKey
	f, err := os.Open(path)
	if err != nil {
		return k, false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() < 12 {
		return k, false
	}
	tail := make([]byte, 12)
	if _, err := f.ReadAt(tail, st.Size()-12); err != nil || string(tail[4:]) != exeOverlayMagic {
		return k, false
	}
	n := int64(binary.BigEndian.Uint32(tail[:4]))
	if n <= 0 || n > 64<<10 || n > st.Size()-12 {
		return k, false
	}
	raw := make([]byte, n)
	if _, err := f.ReadAt(raw, st.Size()-12-n); err != nil {
		return k, false
	}
	if json.Unmarshal(raw, &k) != nil || k.Server == "" || k.Code == "" || k.Pin == "" {
		return k, false
	}
	return k, true
}

func parseSetupKey(text string) (setupKey, error) {
	var k setupKey
	text = strings.TrimSpace(text)
	if !strings.HasPrefix(text, "TSP1.") {
		return k, fmt.Errorf("not a SuperPower setup key (it starts with TSP1.)")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(text, "TSP1."))
	if err != nil {
		return k, fmt.Errorf("setup key is damaged: %w", err)
	}
	if err := json.Unmarshal(raw, &k); err != nil || k.Server == "" || k.Code == "" || k.Pin == "" {
		return k, fmt.Errorf("setup key is incomplete")
	}
	return k, nil
}

// setupWizard runs when the exe is started with no arguments (double-click). It
// asks Windows for administrator rights, then continues in "setup".
func setupWizard() bool {
	if isElevated() {
		setupWizardElevated(false)
		return true
	}
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	params, _ := windows.UTF16PtrFromString("setup")
	if err := windows.ShellExecute(0, verb, file, params, nil, windows.SW_NORMAL); err != nil {
		fmt.Println("Administrator rights are needed to install the SuperPower Agent:", err)
		pause()
	}
	return true
}

// setupWizardElevated installs. A pre-configured exe asks nothing: it installs
// straight away and closes by itself on success (the window stays open only to
// show an error). quiet (setup /quiet, for GPO / Intune / RMM) prints nothing
// to wait on and returns an exit code.
func setupWizardElevated(quiet bool) {
	fmt.Printf("%s %s — setup\n\n", config.Product, version)
	if k, ok := embeddedSetup(); ok { // pre-configured exe from the Deploy page
		mode := k.Mode
		if mode != "desktop" {
			mode = "cli"
		}
		fmt.Printf("Installing (pre-configured):\n  Organization: %s\n  Group:        %s\n  Edition:      %s\n\n",
			k.OrgName, k.GroupName, editionName(map[string][]string{"cli": nil, "desktop": {"desktop"}}[mode]))
		server, eo := k.enrollOptions()
		if err := install(server, k.Code, mode, k.Group, eo); err != nil {
			fmt.Println("\nInstall FAILED:", err)
			if quiet {
				os.Exit(1)
			}
			pause()
			return
		}
		if !quiet {
			fmt.Println("\nDone. This window closes in 5 seconds.")
			time.Sleep(5 * time.Second)
		}
		return
	}
	if quiet {
		fmt.Println("setup /quiet needs a pre-configured installer (Deploy page → download).")
		os.Exit(2)
	}
	var k setupKey
	for {
		text := prompt("Paste the Windows setup key from SuperPower (Organizations): ")
		var err error
		if k, err = parseSetupKey(text); err == nil {
			break
		}
		fmt.Println("  ", err)
	}
	fmt.Println("\nChoose the edition for this computer:")
	fmt.Println("  1) CLI only             — commands and a live shell")
	fmt.Println("  2) CLI + Remote Desktop — also lets operators view and control this screen")
	mode := ""
	for mode == "" {
		switch prompt("Enter 1 or 2: ") {
		case "1":
			mode = "cli"
		case "2":
			mode = "desktop"
		}
	}
	fmt.Println()
	if err := install(k.Server, k.Code, mode, k.Group, enroll.Options{Pin: k.Pin}); err != nil {
		fmt.Println("\nInstall FAILED:", err)
	}
	pause()
}

func pause() { prompt("\nPress Enter to close.") }
