//go:build windows

package desktop

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"superpower/master/shared"
)

var serviceMode bool

// SetServiceMode tells the package the agent runs as a Windows service (session 0),
// so helpers are started on the console session instead of as plain children.
func SetServiceMode(on bool) { serviceMode = on }

// Session is one remote-desktop session backed by a helper process.
type Session struct {
	proc  *os.Process
	in    io.WriteCloser
	inMu  sync.Mutex
	once  sync.Once
	close func()
}

// Start launches a helper. onFrame receives each JPEG frame, onClipboard the
// remote clipboard's text when it changes; onExit is called once, with a reason,
// when the helper ends.
func Start(onFrame func([]byte), onClipboard func(string), onExit func(reason string)) (*Session, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	var (
		proc          *os.Process
		in            io.WriteCloser
		out, errPipe  io.ReadCloser
		closeChildren = func() {}
	)
	if serviceMode {
		proc, in, out, errPipe, err = startInConsoleSession(exe)
	} else {
		cmd := exec.Command(exe, "desktop-helper")
		if in, err = cmd.StdinPipe(); err == nil {
			if out, err = cmd.StdoutPipe(); err == nil {
				if errPipe, err = cmd.StderrPipe(); err == nil {
					err = cmd.Start()
				}
			}
		}
		proc = cmd.Process
		closeChildren = func() { _ = cmd.Wait() }
	}
	if err != nil {
		return nil, fmt.Errorf("start desktop helper: %w", err)
	}

	s := &Session{proc: proc, in: in}
	s.close = closeChildren
	go func() { // helper log lines → agent log
		sc := bufio.NewScanner(errPipe)
		for sc.Scan() {
			log.Printf("desktop-helper: %s", sc.Text())
		}
	}()
	go func() {
		reason := "remote desktop ended"
		r := bufio.NewReaderSize(out, 1<<20)
		for {
			kind, payload, err := readMsg(r)
			if err != nil {
				break
			}
			switch kind {
			case msgFrame:
				onFrame(payload)
			case msgClip:
				onClipboard(string(payload))
			case msgError:
				reason = string(payload)
				log.Printf("desktop-helper error: %s", reason)
			}
		}
		s.Close()
		onExit(reason)
	}()
	return s, nil
}

// Input forwards one browser event to the helper. Ctrl+Alt+Del is raised by the
// service itself (Windows only accepts it from a service).
func (s *Session) Input(ev shared.InputEvent) {
	if ev.Type == "cad" {
		if err := sendSAS(); err != nil {
			log.Printf("ctrl+alt+del: %v", err)
		}
		return
	}
	kind := byte(msgInput)
	var payload []byte
	if ev.Type == "ack" {
		kind = msgAck
	} else {
		payload, _ = json.Marshal(ev)
	}
	s.inMu.Lock()
	_ = writeMsg(s.in, kind, payload)
	s.inMu.Unlock()
}

// Close ends the helper (closing stdin asks it to exit; it is killed after 2 s).
func (s *Session) Close() {
	s.once.Do(func() {
		_ = s.in.Close()
		done := make(chan struct{})
		go func() {
			if s.close != nil {
				s.close()
			}
			if s.proc != nil {
				_, _ = s.proc.Wait()
			}
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			if s.proc != nil {
				_ = s.proc.Kill()
			}
		}
	})
}

// startInConsoleSession starts the helper as SYSTEM on the active console
// session, so it can see the signed-in desktop, the lock screen and UAC prompts.
func startInConsoleSession(exe string) (*os.Process, io.WriteCloser, io.ReadCloser, io.ReadCloser, error) {
	session := windows.WTSGetActiveConsoleSessionId()
	if session == 0xFFFFFFFF {
		return nil, nil, nil, nil, errors.New("no console session is attached (nobody at the physical screen)")
	}
	var self windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(),
		windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY|windows.TOKEN_ASSIGN_PRIMARY|
			windows.TOKEN_ADJUST_DEFAULT|windows.TOKEN_ADJUST_SESSIONID, &self); err != nil {
		return nil, nil, nil, nil, err
	}
	defer self.Close()
	var tok windows.Token
	if err := windows.DuplicateTokenEx(self, windows.MAXIMUM_ALLOWED, nil,
		windows.SecurityImpersonation, windows.TokenPrimary, &tok); err != nil {
		return nil, nil, nil, nil, err
	}
	defer tok.Close()
	if err := windows.SetTokenInformation(tok, windows.TokenSessionId,
		(*byte)(unsafe.Pointer(&session)), uint32(unsafe.Sizeof(session))); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("move helper to session %d: %w", session, err)
	}

	// Hold ForkLock so no other process start inherits these pipe ends.
	syscall.ForkLock.Lock()
	defer syscall.ForkLock.Unlock()
	sa := &windows.SecurityAttributes{InheritHandle: 1}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	var pipes [6]windows.Handle // inR, inW, outR, outW, errR, errW
	cleanup := func() {
		for _, h := range pipes {
			if h != 0 {
				windows.CloseHandle(h)
			}
		}
	}
	for i := 0; i < 3; i++ {
		if err := windows.CreatePipe(&pipes[2*i], &pipes[2*i+1], sa, 0); err != nil {
			cleanup()
			return nil, nil, nil, nil, err
		}
	}
	inR, inW, outR, outW, errR, errW := pipes[0], pipes[1], pipes[2], pipes[3], pipes[4], pipes[5]
	for _, h := range []windows.Handle{inW, outR, errR} { // our ends stay private
		_ = windows.SetHandleInformation(h, windows.HANDLE_FLAG_INHERIT, 0)
	}

	desk, _ := windows.UTF16PtrFromString(`winsta0\default`)
	cmdline, _ := windows.UTF16PtrFromString(syscall.EscapeArg(exe) + " desktop-helper")
	si := &windows.StartupInfo{
		Desktop: desk, Flags: windows.STARTF_USESTDHANDLES | windows.STARTF_USESHOWWINDOW,
		ShowWindow: windows.SW_HIDE, StdInput: inR, StdOutput: outW, StdErr: errW,
	}
	si.Cb = uint32(unsafe.Sizeof(*si))
	var pi windows.ProcessInformation
	err := windows.CreateProcessAsUser(tok, nil, cmdline, nil, nil, true,
		windows.CREATE_NO_WINDOW|windows.CREATE_UNICODE_ENVIRONMENT, nil, nil, si, &pi)
	windows.CloseHandle(inR)
	windows.CloseHandle(outW)
	windows.CloseHandle(errW)
	if err != nil {
		windows.CloseHandle(inW)
		windows.CloseHandle(outR)
		windows.CloseHandle(errR)
		return nil, nil, nil, nil, fmt.Errorf("start helper in session %d: %w", session, err)
	}
	windows.CloseHandle(pi.Thread)
	proc, ferr := os.FindProcess(int(pi.ProcessId))
	windows.CloseHandle(pi.Process)
	if ferr != nil {
		proc = nil
	}
	return proc,
		os.NewFile(uintptr(inW), "helper-stdin"),
		os.NewFile(uintptr(outR), "helper-stdout"),
		os.NewFile(uintptr(errR), "helper-stderr"), nil
}

var procSendSAS = windows.NewLazySystemDLL("sas.dll").NewProc("SendSAS")

// sendSAS raises Ctrl+Alt+Del. Windows accepts it only from a service, and only
// when the "Disable or enable software Secure Attention Sequence" policy allows it.
func sendSAS() error {
	if !serviceMode {
		return errors.New("Ctrl+Alt+Del needs the agent running as a service")
	}
	if err := procSendSAS.Find(); err != nil {
		return err
	}
	procSendSAS.Call(0) // FALSE: caller is a service
	return nil
}
