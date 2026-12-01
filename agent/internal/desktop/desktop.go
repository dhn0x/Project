// Package desktop is the Windows remote-desktop feature of the CLI + Remote
// Desktop edition. The agent service runs in session 0, which has no screen, so
// each session starts a short-lived helper process ("superpower-agent
// desktop-helper") on the console session's input desktop. The helper captures
// the screen as JPEG frames and injects mouse/keyboard input; it talks to the
// agent over its stdin/stdout with small length-prefixed messages.
package desktop

import (
	"encoding/binary"
	"errors"
	"io"
)

// Message types between the agent and its helper.
const (
	msgFrame = 'F' // helper → agent: one JPEG frame
	msgError = 'E' // helper → agent: a human-readable problem
	msgInput = 'I' // agent → helper: one shared.InputEvent as JSON
	msgAck   = 'A' // agent → helper: the browser drew a frame; send another
	msgClip  = 'C' // helper → agent: the remote clipboard's new text (UTF-8)
)

const maxMessage = 32 << 20

func writeMsg(w io.Writer, kind byte, payload []byte) error {
	buf := make([]byte, 5+len(payload))
	buf[0] = kind
	binary.BigEndian.PutUint32(buf[1:5], uint32(len(payload)))
	copy(buf[5:], payload)
	_, err := w.Write(buf) // one write per message keeps messages whole
	return err
}

func readMsg(r io.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[1:5])
	if n > maxMessage {
		return 0, nil, errors.New("helper message too large")
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return hdr[0], payload, nil
}
