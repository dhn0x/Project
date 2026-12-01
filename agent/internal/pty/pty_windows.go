//go:build windows

package pty

import (
	"fmt"
	"os"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

type conTerminal struct {
	hpc     windows.Handle
	in      *os.File // write end: keystrokes to the shell
	out     *os.File // read end: shell output
	process windows.Handle
	once    sync.Once
}

// Start runs PowerShell on a new ConPTY (Windows 10 1809 or later).
func Start(cols, rows int) (Terminal, error) {
	cols, rows = clamp(cols, rows)
	var inR, inW, outR, outW windows.Handle
	if err := windows.CreatePipe(&inR, &inW, nil, 0); err != nil {
		return nil, err
	}
	if err := windows.CreatePipe(&outR, &outW, nil, 0); err != nil {
		windows.CloseHandle(inR)
		windows.CloseHandle(inW)
		return nil, err
	}
	var hpc windows.Handle
	size := windows.Coord{X: int16(cols), Y: int16(rows)}
	if err := windows.CreatePseudoConsole(size, inR, outW, 0, &hpc); err != nil {
		for _, h := range []windows.Handle{inR, inW, outR, outW} {
			windows.CloseHandle(h)
		}
		return nil, fmt.Errorf("ConPTY unavailable (needs Windows 10 1809+): %w", err)
	}
	// The pseudo console holds its own references to these ends.
	windows.CloseHandle(inR)
	windows.CloseHandle(outW)

	t := &conTerminal{hpc: hpc, in: os.NewFile(uintptr(inW), "conpty-in"), out: os.NewFile(uintptr(outR), "conpty-out")}
	if err := t.spawn(); err != nil {
		t.Close()
		return nil, err
	}
	return t, nil
}

func (t *conTerminal) spawn() error {
	attrs, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return err
	}
	defer attrs.Delete()
	// The attribute value is the HPCON itself, not a pointer to it.
	if err := attrs.Update(windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
		*(*unsafe.Pointer)(unsafe.Pointer(&t.hpc)), unsafe.Sizeof(t.hpc)); err != nil {
		return err
	}
	si := &windows.StartupInfoEx{ProcThreadAttributeList: attrs.List()}
	si.Cb = uint32(unsafe.Sizeof(*si))
	si.Flags = windows.STARTF_USESTDHANDLES // no inherited std handles: ConPTY supplies them

	cmdline, _ := windows.UTF16PtrFromString(`powershell.exe -NoLogo`)
	var dir *uint16
	if d := os.Getenv("SystemRoot"); d != "" {
		dir, _ = windows.UTF16PtrFromString(d + `\System32`)
	}
	var pi windows.ProcessInformation
	if err := windows.CreateProcess(nil, cmdline, nil, nil, false,
		windows.EXTENDED_STARTUPINFO_PRESENT|windows.CREATE_UNICODE_ENVIRONMENT, nil, dir, &si.StartupInfo, &pi); err != nil {
		return fmt.Errorf("start powershell: %w", err)
	}
	windows.CloseHandle(pi.Thread)
	t.process = pi.Process
	return nil
}

func (t *conTerminal) Read(p []byte) (int, error)  { return t.out.Read(p) }
func (t *conTerminal) Write(p []byte) (int, error) { return t.in.Write(p) }

func (t *conTerminal) Resize(cols, rows int) error {
	cols, rows = clamp(cols, rows)
	return windows.ResizePseudoConsole(t.hpc, windows.Coord{X: int16(cols), Y: int16(rows)})
}

// Wait must be called once per terminal. It returns when the shell exits, then closes the pseudo console so a
// pending Read sees EOF.
func (t *conTerminal) Wait() error {
	if t.process == 0 {
		return nil
	}
	_, err := windows.WaitForSingleObject(t.process, windows.INFINITE)
	t.Close()
	windows.CloseHandle(t.process) // only here, so Close never races the wait
	return err
}

func (t *conTerminal) Close() error {
	t.once.Do(func() {
		if t.process != 0 {
			_ = windows.TerminateProcess(t.process, 1)
		}
		_ = t.in.Close()
		windows.ClosePseudoConsole(t.hpc) // flushes and ends output; Read returns EOF
		_ = t.out.Close()
	})
	return nil
}
