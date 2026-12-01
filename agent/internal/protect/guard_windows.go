//go:build windows

package protect

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/mgr"

	"superpower/agent/internal/config"
)

// Hardening beyond the service ACL. A local administrator could otherwise
// disable the agent by editing its registry key (Start=4), or delete/replace
// its program files. While protection is on:
//   - the service's registry key is read-only for everyone but SYSTEM;
//   - the program folder is read-and-run only for everyone but SYSTEM;
//   - a watchdog re-applies all of it every 30 s, puts the startup type back to
//     Automatic, and reports every change it had to undo to the master (audit).
// All of it is lifted when the master approves a local stop / uninstall.

const (
	regPath = `SYSTEM\CurrentControlSet\Services\` + config.ServiceName
	// KA: full control; KR: read. CI: also for subkeys. P: no inherited entries.
	sddlRegProtected = "D:P(A;CI;KA;;;SY)(A;CI;KR;;;BA)(A;CI;KR;;;BU)"
	sddlRegReleased  = "D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CI;KR;;;BU)"
	// FA: full control; 0x1200a9: read & execute. OICI: files and subfolders.
	sddlDirProtected = "D:P(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BA)(A;OICI;0x1200a9;;;BU)"
	sddlDirReleased  = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
	guardEvery       = 30 * time.Second
)

var (
	guardMu   sync.Mutex
	guarding  bool // protection on: the watchdog repairs and reports
	guardOnce sync.Once
	// baseline: each guarded object's DACL as Windows reported it right after we
	// set it; the watchdog compares against this (immune to formatting quirks).
	baseline = map[string]string{}
)

func remember(key, cur string) {
	guardMu.Lock()
	baseline[key] = cur
	guardMu.Unlock()
}

func changed(key, cur string) bool {
	guardMu.Lock()
	defer guardMu.Unlock()
	b, ok := baseline[key]
	return ok && cur != "" && cur != b
}

func namedDACL(name string, typ windows.SE_OBJECT_TYPE) string {
	sd, err := windows.GetNamedSecurityInfo(name, typ, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return ""
	}
	return daclOnly(sd.String())
}

func serviceDACL() string {
	m, err := mgr.Connect()
	if err != nil {
		return ""
	}
	defer m.Disconnect()
	s, err := m.OpenService(config.ServiceName)
	if err != nil {
		return ""
	}
	defer s.Close()
	sd, err := windows.GetSecurityInfo(s.Handle, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return ""
	}
	return daclOnly(sd.String())
}

// snapshot records the current (just-locked) state as the baseline.
func snapshot() {
	remember("service", serviceDACL())
	remember("registry", namedDACL(`MACHINE\`+regPath, windows.SE_REGISTRY_KEY))
	if d := installDir(); d != "" {
		remember("folder", namedDACL(d, windows.SE_FILE_OBJECT))
	}
}

// installDir is the folder the service runs from (only guarded when it is the
// SuperPower install folder, never a developer's build directory).
func installDir() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	d := filepath.Dir(exe)
	if !strings.Contains(strings.ToLower(d), `superpower\agent`) {
		return ""
	}
	return d
}

func setNamed(name string, typ windows.SE_OBJECT_TYPE, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(name, typ,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

// sameDACL compares an object's DACL with the wanted one (both normalised).
func sameDACL(name string, typ windows.SE_OBJECT_TYPE, sddl string) bool {
	cur, err := windows.GetNamedSecurityInfo(name, typ, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	want, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return false
	}
	return daclOnly(cur.String()) == daclOnly(want.String())
}

// daclOnly keeps just the access entries of an SDDL string: Windows adds
// control flags (e.g. "D:PAI" for "D:P") that do not change who may do what.
func daclOnly(s string) string {
	if i := strings.Index(s, "D:"); i >= 0 {
		s = s[i+2:]
	}
	if i := strings.Index(s, "S:"); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, "("); i >= 0 {
		s = s[i:]
	}
	return s
}

// harden applies (on) or lifts (off) the registry and folder locks.
func harden(on bool) error {
	reg, dir := sddlRegReleased, sddlDirReleased
	if on {
		reg, dir = sddlRegProtected, sddlDirProtected
	}
	var errs []string
	if err := setNamed(`MACHINE\`+regPath, windows.SE_REGISTRY_KEY, reg); err != nil {
		errs = append(errs, "registry: "+err.Error())
	}
	if d := installDir(); d != "" {
		if err := setNamed(d, windows.SE_FILE_OBJECT, dir); err != nil {
			errs = append(errs, "folder: "+err.Error())
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

func setGuarding(on bool) {
	guardMu.Lock()
	guarding = on
	guardMu.Unlock()
	if on {
		guardOnce.Do(func() { go watchdog() })
	}
}

func watchdog() {
	for {
		time.Sleep(guardEvery)
		guardMu.Lock()
		on := guarding
		guardMu.Unlock()
		if on {
			repair()
		}
	}
}

// repair puts back whatever was changed while protection is on, and reports it.
func repair() {
	var fixed []string
	// startup type (an administrator may have set it to Disabled/Manual in the registry)
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, regPath, registry.QUERY_VALUE); err == nil {
		start, _, err := k.GetIntegerValue("Start")
		k.Close()
		if err == nil && start != 2 {
			if err := setAutomatic(); err == nil {
				fixed = append(fixed, fmt.Sprintf("service startup type was changed to %s; set back to Automatic", startName(start)))
			}
		}
	}
	// service, registry key and program folder permissions
	if changed("service", serviceDACL()) {
		if err := setACL(sddlProtected); err == nil {
			fixed = append(fixed, "service permissions were changed; restored")
		}
	}
	if changed("registry", namedDACL(`MACHINE\`+regPath, windows.SE_REGISTRY_KEY)) {
		if err := setNamed(`MACHINE\`+regPath, windows.SE_REGISTRY_KEY, sddlRegProtected); err == nil {
			fixed = append(fixed, "registry key permissions were changed; restored")
		}
	}
	if d := installDir(); d != "" && changed("folder", namedDACL(d, windows.SE_FILE_OBJECT)) {
		if err := setNamed(d, windows.SE_FILE_OBJECT, sddlDirProtected); err == nil {
			fixed = append(fixed, "program folder permissions were changed; restored")
		}
	}
	if len(fixed) > 0 {
		snapshot()
	}
	for _, f := range fixed {
		Tampered(f)
	}
}

func startName(v uint64) string {
	switch v {
	case 2:
		return "Automatic"
	case 3:
		return "Manual"
	case 4:
		return "Disabled"
	}
	return fmt.Sprintf("%d", v)
}

func setAutomatic() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(config.ServiceName)
	if err != nil {
		return err
	}
	defer s.Close()
	c, err := s.Config()
	if err != nil {
		return err
	}
	c.StartType = mgr.StartAutomatic
	return s.UpdateConfig(c)
}
