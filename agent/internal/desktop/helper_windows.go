//go:build windows

package desktop

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"image"
	"image/jpeg"
	"os"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"superpower/master/shared"
)

var (
	user32 = windows.NewLazySystemDLL("user32.dll")
	gdi32  = windows.NewLazySystemDLL("gdi32.dll")

	pGetSystemMetrics   = user32.NewProc("GetSystemMetrics")
	pGetDC              = user32.NewProc("GetDC")
	pReleaseDC          = user32.NewProc("ReleaseDC")
	pOpenInputDesktop   = user32.NewProc("OpenInputDesktop")
	pSetThreadDesktop   = user32.NewProc("SetThreadDesktop")
	pCloseDesktop       = user32.NewProc("CloseDesktop")
	pGetCursorInfo      = user32.NewProc("GetCursorInfo")
	pGetIconInfo        = user32.NewProc("GetIconInfo")
	pDrawIconEx         = user32.NewProc("DrawIconEx")
	pSendInput          = user32.NewProc("SendInput")
	pMapVirtualKey      = user32.NewProc("MapVirtualKeyW")
	pSetDpiAwarenessCtx = user32.NewProc("SetProcessDpiAwarenessContext")
	pSetProcessDPIAware = user32.NewProc("SetProcessDPIAware")
	pCreateCompatibleDC = gdi32.NewProc("CreateCompatibleDC")
	pCreateDIBSection   = gdi32.NewProc("CreateDIBSection")
	pSelectObject       = gdi32.NewProc("SelectObject")
	pBitBlt             = gdi32.NewProc("BitBlt")
	pDeleteObject       = gdi32.NewProc("DeleteObject")
	pDeleteDC           = gdi32.NewProc("DeleteDC")
)

const (
	smXVirtualScreen  = 76
	smYVirtualScreen  = 77
	smCXVirtualScreen = 78
	smCYVirtualScreen = 79
	srcCopy           = 0x00CC0020
	captureBlt        = 0x40000000
	genericAll        = 0x10000000
	cursorShowing     = 1
	diNormal          = 3

	maxWidth    = 1920 // larger screens are downscaled before encoding
	jpegQuality = 60
	frameEvery  = 66 * time.Millisecond // at most ~15 frames per second
	maxCredits  = 3                     // frames in flight before the browser acks
)

type bitmapInfoHeader struct {
	Size          uint32
	Width         int32
	Height        int32
	Planes        uint16
	BitCount      uint16
	Compression   uint32
	SizeImage     uint32
	XPelsPerMeter int32
	YPelsPerMeter int32
	ClrUsed       uint32
	ClrImportant  uint32
}

type cursorInfo struct {
	Size   uint32
	Flags  uint32
	Cursor windows.Handle
	X, Y   int32
}

type iconInfo struct {
	IsIcon   int32
	HotX     uint32
	HotY     uint32
	MaskBmp  windows.Handle
	ColorBmp windows.Handle
}

// mouseInput / keyInput mirror the Win32 INPUT union (40 bytes on amd64).
type mouseInput struct {
	Type      uint32
	_         uint32
	Dx, Dy    int32
	MouseData uint32
	Flags     uint32
	Time      uint32
	Extra     uintptr
}

type keyInput struct {
	Type  uint32
	_     uint32
	Vk    uint16
	Scan  uint16
	Flags uint32
	Time  uint32
	Extra uintptr
	_     [8]byte
}

// RunHelper is the desktop-helper process: capture frames on demand and inject
// input, until stdin closes.
func RunHelper() error {
	runtime.LockOSThread() // desktop switching is per thread
	if pSetDpiAwarenessCtx.Find() == nil {
		pSetDpiAwarenessCtx.Call(^uintptr(3)) // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 (-4)
	} else {
		pSetProcessDPIAware.Call()
	}

	out := os.Stdout
	type msg struct {
		kind    byte
		payload []byte
	}
	msgs := make(chan msg, 256)
	go func() {
		r := bufio.NewReader(os.Stdin)
		for {
			kind, payload, err := readMsg(r)
			if err != nil {
				close(msgs)
				return
			}
			msgs <- msg{kind, payload}
		}
	}()

	c := &capturer{}
	defer c.release()
	var desk uintptr
	follow := func() { desk = followInputDesktop(desk) }
	credits := 2 // two frames in flight hides one network round trip
	var last uint32
	lastSent := time.Time{}
	reported := ""
	tick := time.NewTicker(frameEvery)
	defer tick.Stop()
	// Clipboard: report text copied on the remote machine (changes only, not what
	// was there before the session), and do not echo back what the browser set.
	clipTick := time.NewTicker(500 * time.Millisecond)
	defer clipTick.Stop()
	clipSeen := clipboardSeq()
	for {
		select {
		case <-clipTick.C:
			if seq := clipboardSeq(); seq != clipSeen {
				clipSeen = seq
				if text, err := getClipboard(); err == nil && text != "" {
					_ = writeMsg(out, msgClip, []byte(text))
				}
			}
		case m, ok := <-msgs:
			if !ok {
				return nil
			}
			switch m.kind {
			case msgAck:
				if credits < maxCredits {
					credits++
				}
			case msgInput:
				var ev shared.InputEvent
				if json.Unmarshal(m.payload, &ev) != nil {
					continue
				}
				follow()
				switch ev.Type {
				case "clipboard":
					if err := setClipboard(ev.Text); err != nil {
						_ = writeMsg(out, msgError, []byte("paste: "+err.Error()))
					}
					clipSeen = clipboardSeq()
				case "type":
					typeText(ev.Text)
				default:
					inject(ev)
				}
			}
		case <-tick.C:
			if credits == 0 {
				continue
			}
			follow()
			img, sum, err := c.grab()
			if err != nil {
				if err.Error() != reported { // report each new problem once
					reported = err.Error()
					_ = writeMsg(out, msgError, []byte(reported))
				}
				continue
			}
			// Unchanged screens are re-sent only every 2 s (keeps the view alive).
			if sum == last && time.Since(lastSent) < 2*time.Second {
				continue
			}
			var buf bytes.Buffer
			if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: jpegQuality}); err != nil {
				continue
			}
			if err := writeMsg(out, msgFrame, buf.Bytes()); err != nil {
				return err
			}
			last, lastSent, reported = sum, time.Now(), ""
			credits--
		}
	}
}

// followInputDesktop switches this thread to whichever desktop receives input
// (the signed-in desktop, the lock screen, or a UAC prompt).
func followInputDesktop(prev uintptr) uintptr {
	h, _, _ := pOpenInputDesktop.Call(0, 0, genericAll)
	if h == 0 {
		return prev // not allowed (e.g. helper not running as SYSTEM): keep the current one
	}
	if r, _, _ := pSetThreadDesktop.Call(h); r == 0 {
		pCloseDesktop.Call(h)
		return prev
	}
	if prev != 0 {
		pCloseDesktop.Call(prev)
	}
	return h
}

type capturer struct {
	memDC, bmp uintptr
	bits       unsafe.Pointer
	x, y, w, h int
	img        *image.RGBA
	step       int
}

func metric(i int) int {
	r, _, _ := pGetSystemMetrics.Call(uintptr(i))
	return int(int32(r))
}

func (c *capturer) release() {
	if c.bmp != 0 {
		pDeleteObject.Call(c.bmp)
		c.bmp = 0
	}
	if c.memDC != 0 {
		pDeleteDC.Call(c.memDC)
		c.memDC = 0
	}
}

// setup (re)creates the capture bitmap when the virtual screen changes size.
func (c *capturer) setup(screen uintptr, x, y, w, h int) error {
	c.release()
	c.memDC, _, _ = pCreateCompatibleDC.Call(screen)
	if c.memDC == 0 {
		return fmt.Errorf("CreateCompatibleDC failed")
	}
	bi := bitmapInfoHeader{Width: int32(w), Height: -int32(h), Planes: 1, BitCount: 32} // top-down BGRA
	bi.Size = uint32(unsafe.Sizeof(bi))
	var bmi [44]byte // BITMAPINFO: header + one RGBQUAD
	*(*bitmapInfoHeader)(unsafe.Pointer(&bmi[0])) = bi
	c.bmp, _, _ = pCreateDIBSection.Call(c.memDC, uintptr(unsafe.Pointer(&bmi[0])), 0, uintptr(unsafe.Pointer(&c.bits)), 0, 0)
	if c.bmp == 0 || c.bits == nil {
		return fmt.Errorf("CreateDIBSection failed")
	}
	pSelectObject.Call(c.memDC, c.bmp)
	c.step = (w + maxWidth - 1) / maxWidth
	c.x, c.y, c.w, c.h = x, y, w, h
	c.img = image.NewRGBA(image.Rect(0, 0, w/c.step, h/c.step))
	return nil
}

// grab captures the whole virtual screen and returns it (downscaled to at most
// maxWidth) with a checksum of the raw pixels.
func (c *capturer) grab() (*image.RGBA, uint32, error) {
	x, y := metric(smXVirtualScreen), metric(smYVirtualScreen)
	w, h := metric(smCXVirtualScreen), metric(smCYVirtualScreen)
	if w <= 0 || h <= 0 {
		return nil, 0, fmt.Errorf("no screen to capture")
	}
	screen, _, _ := pGetDC.Call(0)
	if screen == 0 {
		return nil, 0, fmt.Errorf("cannot open the screen (desktop locked or not accessible)")
	}
	defer pReleaseDC.Call(0, screen)
	if c.memDC == 0 || w != c.w || h != c.h || x != c.x || y != c.y {
		if err := c.setup(screen, x, y, w, h); err != nil {
			return nil, 0, err
		}
	}
	if r, _, _ := pBitBlt.Call(c.memDC, 0, 0, uintptr(w), uintptr(h), screen, uintptr(x), uintptr(y), srcCopy|captureBlt); r == 0 {
		return nil, 0, fmt.Errorf("screen copy failed (secure desktop not accessible)")
	}
	c.drawCursor()

	raw := unsafe.Slice((*byte)(c.bits), w*h*4)
	sum := crc32.ChecksumIEEE(raw)
	dst, step := c.img.Pix, c.step
	dw, dh := c.img.Rect.Dx(), c.img.Rect.Dy()
	for row := 0; row < dh; row++ {
		src := raw[row*step*w*4:]
		d := dst[row*dw*4 : (row+1)*dw*4]
		for col := 0; col < dw; col++ {
			s := src[col*step*4:]
			d[col*4], d[col*4+1], d[col*4+2], d[col*4+3] = s[2], s[1], s[0], 255
		}
	}
	return c.img, sum, nil
}

func (c *capturer) drawCursor() {
	ci := cursorInfo{}
	ci.Size = uint32(unsafe.Sizeof(ci))
	if r, _, _ := pGetCursorInfo.Call(uintptr(unsafe.Pointer(&ci))); r == 0 || ci.Flags&cursorShowing == 0 {
		return
	}
	var ii iconInfo
	if r, _, _ := pGetIconInfo.Call(uintptr(ci.Cursor), uintptr(unsafe.Pointer(&ii))); r == 0 {
		return
	}
	if ii.MaskBmp != 0 {
		pDeleteObject.Call(uintptr(ii.MaskBmp))
	}
	if ii.ColorBmp != 0 {
		pDeleteObject.Call(uintptr(ii.ColorBmp))
	}
	px := int(ci.X) - c.x - int(ii.HotX)
	py := int(ci.Y) - c.y - int(ii.HotY)
	pDrawIconEx.Call(c.memDC, uintptr(px), uintptr(py), uintptr(ci.Cursor), 0, 0, 0, 0, diNormal)
}

const (
	inputMouse    = 0
	inputKeyboard = 1

	mouseMove       = 0x0001
	mouseLeftDown   = 0x0002
	mouseLeftUp     = 0x0004
	mouseRightDown  = 0x0008
	mouseRightUp    = 0x0010
	mouseMiddleDown = 0x0020
	mouseMiddleUp   = 0x0040
	mouseWheel      = 0x0800
	mouseVirtual    = 0x4000
	mouseAbsolute   = 0x8000

	keyExtended = 0x0001
	keyUp       = 0x0002
)

func sendMouse(m mouseInput) {
	m.Type = inputMouse
	pSendInput.Call(1, uintptr(unsafe.Pointer(&m)), unsafe.Sizeof(m))
}

func inject(ev shared.InputEvent) {
	clampUnit := func(v float64) int32 {
		if v < 0 {
			v = 0
		} else if v > 1 {
			v = 1
		}
		return int32(v * 65535)
	}
	move := mouseInput{Dx: clampUnit(ev.X), Dy: clampUnit(ev.Y), Flags: mouseMove | mouseAbsolute | mouseVirtual}
	switch ev.Type {
	case "move":
		sendMouse(move)
	case "down", "up":
		sendMouse(move)
		flags := map[string][3]uint32{"down": {mouseLeftDown, mouseMiddleDown, mouseRightDown},
			"up": {mouseLeftUp, mouseMiddleUp, mouseRightUp}}[ev.Type]
		if ev.Button >= 0 && ev.Button <= 2 {
			sendMouse(mouseInput{Flags: flags[ev.Button]})
		}
	case "wheel":
		delta := int32(-120)
		if ev.Delta < 0 {
			delta = 120
		}
		sendMouse(mouseInput{Flags: mouseWheel, MouseData: uint32(delta)})
	case "keydown", "keyup":
		vk, ok := keyCodes[ev.Code]
		if !ok {
			return
		}
		scan, _, _ := pMapVirtualKey.Call(uintptr(vk), 0)
		k := keyInput{Type: inputKeyboard, Vk: vk, Scan: uint16(scan)}
		if extendedKeys[ev.Code] {
			k.Flags |= keyExtended
		}
		if ev.Type == "keyup" {
			k.Flags |= keyUp
		}
		pSendInput.Call(1, uintptr(unsafe.Pointer(&k)), unsafe.Sizeof(k))
	}
}
