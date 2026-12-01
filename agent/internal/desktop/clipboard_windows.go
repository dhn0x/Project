//go:build windows

package desktop

import (
	"errors"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Clipboard sync for remote desktop (text only). The helper runs on the console
// session's window station, so it shares the logged-on user's clipboard.

var (
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	pOpenClipboard          = user32.NewProc("OpenClipboard")
	pCloseClipboard         = user32.NewProc("CloseClipboard")
	pEmptyClipboard         = user32.NewProc("EmptyClipboard")
	pGetClipboardData       = user32.NewProc("GetClipboardData")
	pSetClipboardData       = user32.NewProc("SetClipboardData")
	pIsClipboardFormatAvail = user32.NewProc("IsClipboardFormatAvailable")
	pGetClipboardSeq        = user32.NewProc("GetClipboardSequenceNumber")
	pGlobalAlloc            = kernel32.NewProc("GlobalAlloc")
	pGlobalFree             = kernel32.NewProc("GlobalFree")
	pGlobalLock             = kernel32.NewProc("GlobalLock")
	pGlobalUnlock           = kernel32.NewProc("GlobalUnlock")
	pGlobalSize             = kernel32.NewProc("GlobalSize")
)

const (
	cfUnicodeText = 13
	gmemMoveable  = 0x0002
	keyUnicode    = 0x0004
	vkReturn      = 0x0D
	maxClipText   = 1 << 20 // characters; larger clipboards are not synced
)

// globalPtr turns a GlobalLock address (Windows-owned memory, never moved by Go)
// into a pointer.
func globalPtr(p uintptr) unsafe.Pointer { return *(*unsafe.Pointer)(unsafe.Pointer(&p)) }

func clipboardSeq() uint32 {
	n, _, _ := pGetClipboardSeq.Call()
	return uint32(n)
}

// openClipboard retries briefly: another program may hold the clipboard.
func openClipboard() error {
	for i := 0; i < 10; i++ {
		if r, _, _ := pOpenClipboard.Call(0); r != 0 {
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	return errors.New("clipboard is busy")
}

// setClipboard puts text on the remote clipboard.
func setClipboard(text string) error {
	u := utf16.Encode([]rune(text))
	u = append(u, 0)
	size := uintptr(len(u) * 2)
	h, _, _ := pGlobalAlloc.Call(gmemMoveable, size)
	if h == 0 {
		return errors.New("GlobalAlloc failed")
	}
	p, _, _ := pGlobalLock.Call(h)
	if p == 0 {
		pGlobalFree.Call(h)
		return errors.New("GlobalLock failed")
	}
	copy(unsafe.Slice((*uint16)(globalPtr(p)), len(u)), u)
	pGlobalUnlock.Call(h)

	if err := openClipboard(); err != nil {
		pGlobalFree.Call(h)
		return err
	}
	defer pCloseClipboard.Call()
	pEmptyClipboard.Call()
	if r, _, _ := pSetClipboardData.Call(cfUnicodeText, h); r == 0 {
		pGlobalFree.Call(h) // ownership passes to the system only on success
		return errors.New("SetClipboardData failed")
	}
	return nil
}

// getClipboard returns the remote clipboard's text ("" when it holds no text).
func getClipboard() (string, error) {
	if r, _, _ := pIsClipboardFormatAvail.Call(cfUnicodeText); r == 0 {
		return "", nil
	}
	if err := openClipboard(); err != nil {
		return "", err
	}
	defer pCloseClipboard.Call()
	h, _, _ := pGetClipboardData.Call(cfUnicodeText)
	if h == 0 {
		return "", nil
	}
	p, _, _ := pGlobalLock.Call(h)
	if p == 0 {
		return "", nil
	}
	defer pGlobalUnlock.Call(h)
	sz, _, _ := pGlobalSize.Call(h)
	n := int(sz / 2)
	if n > maxClipText {
		return "", errors.New("clipboard text too large to sync")
	}
	buf := unsafe.Slice((*uint16)(globalPtr(p)), n)
	for i, c := range buf {
		if c == 0 {
			buf = buf[:i]
			break
		}
	}
	return string(utf16.Decode(buf)), nil
}

// typeText types text as Unicode keystrokes: works where pasting does not
// (sign-in and UAC screens, consoles that block paste). Newlines press Enter.
func typeText(text string) {
	send := func(k keyInput) { pSendInput.Call(1, uintptr(unsafe.Pointer(&k)), unsafe.Sizeof(k)) }
	for _, r := range text {
		switch r {
		case '\r':
			continue
		case '\n':
			send(keyInput{Type: inputKeyboard, Vk: vkReturn})
			send(keyInput{Type: inputKeyboard, Vk: vkReturn, Flags: keyUp})
			continue
		}
		for _, u := range utf16.Encode([]rune{r}) {
			send(keyInput{Type: inputKeyboard, Scan: u, Flags: keyUnicode})
			send(keyInput{Type: inputKeyboard, Scan: u, Flags: keyUnicode | keyUp})
		}
		time.Sleep(2 * time.Millisecond) // some apps drop keys sent too fast
	}
}
