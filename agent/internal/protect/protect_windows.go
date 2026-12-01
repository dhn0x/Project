//go:build windows

package protect

import (
	"errors"
	"log"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"

	"superpower/agent/internal/config"
)

// Service ACLs (SDDL). Rights: CC query config, LC query status, SW enum deps,
// RP start, WP stop, DT pause, LO interrogate, CR user control, RC read,
// DC change config, SD delete, WD write DACL, WO write owner.
const (
	// Protected: only SYSTEM (the agent itself) may stop, change or delete the
	// service; Administrators may still query and start it.
	sddlProtected = "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWRPLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"
	// Released: Windows' default service ACL (Administrators have full control).
	sddlReleased = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"
)

var serviceMode bool

// Event tells the Windows service handler what to accept from the SCM.
type Event int

const (
	AllowStop Event = iota // approved: accept SCM stop requests
	DenyStop               // protected: refuse SCM stop requests
	StopNow                // approved stop: end the service now
)

// Events is read by the Windows service handler.
var Events = make(chan Event, 8)

// SetServiceMode turns protection on when running under the SCM. Outside a
// service (tests, `superpower-agent run` in a console) it does nothing.
func SetServiceMode(on bool) { serviceMode = on }

func setACL(sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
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
	return windows.SetSecurityInfo(s.Handle, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

func send(e Event) {
	select {
	case Events <- e:
	default:
	}
}

func lock() (bool, error) {
	if !serviceMode {
		return false, nil
	}
	send(DenyStop)
	if err := setACL(sddlProtected); err != nil {
		return true, err
	}
	if err := harden(true); err != nil {
		log.Printf("protection: %v", err)
	}
	_ = setAutomatic()
	snapshot()
	setGuarding(true)
	return true, nil
}

func release() error {
	if !serviceMode {
		return errors.New("not running as a service")
	}
	setGuarding(false)
	if err := setACL(sddlReleased); err != nil {
		return err
	}
	if err := harden(false); err != nil {
		log.Printf("protection: %v", err)
	}
	send(AllowStop)
	return nil
}

func stopService() error {
	if !serviceMode {
		return errors.New("not running as a service")
	}
	setGuarding(false)
	if err := setACL(sddlReleased); err != nil { // so an administrator can start it again
		return err
	}
	if err := harden(false); err != nil {
		log.Printf("protection: %v", err)
	}
	CleanExit()
	send(StopNow)
	return nil
}

// On Windows the running service (SYSTEM) lifts its own protection when the
// master pushes "release" after authorizing the uninstall; an administrator
// cannot change the protected ACL, so there is nothing to do here.
func releaseForUninstall() error { return nil }
