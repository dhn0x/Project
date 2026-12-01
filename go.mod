// Single Go module covering the agent and master so they share the wire
// protocol package (superpower/master/shared) without drift. In a larger team this
// can be split into agent/ and master/ modules joined by a go.work workspace;
// the shared package would then move to its own module.
module superpower

go 1.22

require (
	github.com/creack/pty v1.1.24
	github.com/gorilla/websocket v1.5.1
	golang.org/x/crypto v0.24.0
	golang.org/x/sys v0.21.0
)

require (
	golang.org/x/net v0.21.0 // indirect
	golang.org/x/term v0.21.0
)
