// superpower is the operator's command-line tool for SuperPower: log in to
// the master, list agents, run commands, open a live shell on an agent from your
// own terminal, and `superpower mcp` to let an AI assistant (Claude Code) do the
// same as tools. It uses the master's REST API with the operator's login, so
// policy, audit and session history are the same as in the web GUI.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"
)

const version = "1.2.0"

// userAgent tells the master which tool made a request (shown in its audit trail).
var userAgent = "superpower-cli/" + version

const usage = `superpower — SuperPower operator CLI

  superpower login <master-url> [--user admin] [--pin sha256//...] [--password-stdin]
  superpower logout
  superpower agents [filter]                 list agents (ID, status, host, IP, org)
  superpower exec <agent> <command...>       run one command, print its output
  superpower shell <agent>                   one-off interactive shell (Ctrl+] to leave)
  superpower shell --keep <name> <agent>     kept shell: start or continue it (Ctrl+] leaves, it keeps running)
  superpower shells [--all]                  list kept shells (opened by you, Claude, anyone)
  superpower attach <id|name>                join a kept shell, e.g. to watch Claude work
  superpower close <id|name>                 end a kept shell
  superpower update --all | <agent>...       update agents to the newest build on the master
  superpower mcp                             MCP server for AI assistants (stdio)
  superpower version

<agent> is an agent ID (AGT-...) or a hostname. Example master URL:
https://192.168.1.100:9443 (the web GUI address).

Claude Code:  claude mcp add --scope user superpower -- superpower mcp
`

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	var err error
	switch cmd, args := os.Args[1], os.Args[2:]; cmd {
	case "login":
		err = cmdLogin(args)
	case "logout":
		err = os.Remove(configPath())
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
	case "agents":
		err = cmdAgents(args)
	case "exec", "run":
		err = cmdExec(args)
	case "shell", "ssh":
		err = cmdShell(args)
	case "shells":
		err = cmdShells(args)
	case "attach", "join":
		err = cmdAttach(args)
	case "close":
		err = cmdClose(args)
	case "update":
		err = cmdUpdate(args)
	case "mcp":
		userAgent = "superpower-mcp/" + version // Claude Code drives this process
		err = runMCP()
	case "version", "--version":
		fmt.Println("superpower", version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "superpower:", err)
		os.Exit(1)
	}
}

func cmdLogin(args []string) error {
	fs := flag.NewFlagSet("login", flag.ExitOnError)
	user := fs.String("user", "admin", "operator name")
	pin := fs.String("pin", "", "expected master key pin (sha256//...); default: trust the key seen now")
	stdin := fs.Bool("password-stdin", false, "read the password from stdin (scripts)")
	var master string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		master, args = args[0], args[1:]
	}
	_ = fs.Parse(args)
	if master == "" && fs.NArg() > 0 {
		master = fs.Arg(0)
	}
	if master == "" {
		if old, err := loadConfig(); err == nil {
			master = old.URL
		} else {
			return errors.New("usage: superpower login https://<master>:9443")
		}
	}
	if !strings.Contains(master, "://") {
		master = "https://" + master
	}
	master = strings.TrimRight(master, "/")

	var pw string
	if *stdin {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && err != io.EOF {
			return err
		}
		pw = strings.TrimRight(line, "\r\n")
	} else {
		fmt.Fprintf(os.Stderr, "Password for %s on %s: ", *user, master)
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return err
		}
		pw = string(b)
	}

	var seen string
	hc := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: pinnedTLS(*pin, &seen)}}
	c := &api{cfg: &cliConfig{URL: master}, http: hc}
	var out struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
		Username  string    `json:"username"`
	}
	if err := c.call("POST", "/api/v1/auth/login", map[string]string{"username": *user, "password": pw}, &out); err != nil {
		return err
	}
	cfg := &cliConfig{URL: master, Pin: seen, User: out.Username, Token: out.Token, Expires: out.ExpiresAt}
	if err := cfg.save(); err != nil {
		return err
	}
	fmt.Printf("Logged in to %s as %s (until %s).\nMaster key pin: %s\n", master, cfg.User, cfg.Expires.Local().Format("02 Jan 15:04"), seen)
	if *pin == "" {
		fmt.Println("Check that the pin matches the one in the web GUI (Deploy Agent page / master log).")
	}
	return nil
}

func sortAgents(list []agentInfo) {
	sort.Slice(list, func(i, j int) bool {
		if (list[i].Status == "online") != (list[j].Status == "online") {
			return list[i].Status == "online"
		}
		return list[i].AgentID < list[j].AgentID
	})
}

func client() (*api, error) {
	cfg, err := loadConfig()
	if err != nil {
		return nil, err
	}
	return newAPI(cfg), nil
}

func cmdAgents(args []string) error {
	c, err := client()
	if err != nil {
		return err
	}
	list, err := c.agents()
	if err != nil {
		return err
	}
	fmt.Print(agentTable(list, strings.Join(args, " ")))
	return nil
}

func cmdExec(args []string) error {
	if len(args) < 2 {
		return errors.New("usage: superpower exec <agent> <command...>")
	}
	c, err := client()
	if err != nil {
		return err
	}
	ag, err := c.resolve(args[0])
	if err != nil {
		return err
	}
	r, err := c.exec(ag.AgentID, strings.Join(args[1:], " "), 120)
	if err != nil {
		return err
	}
	fmt.Print(r.Stdout)
	fmt.Fprint(os.Stderr, r.Stderr)
	if r.ExitCode != 0 {
		os.Exit(r.ExitCode)
	}
	return nil
}

// cmdShell is an interactive terminal on the agent, like ssh. Ctrl+] leaves.
func cmdShell(args []string) error {
	keep := ""
	if len(args) == 3 && args[0] == "--keep" {
		keep, args = args[1], args[2:]
	}
	if len(args) != 1 {
		return errors.New("usage: superpower shell [--keep <name>] <agent>")
	}
	c, err := client()
	if err != nil {
		return err
	}
	ag, err := online(c, args[0])
	if err != nil {
		return err
	}
	if keep != "" {
		k, err := c.createShell(ag.AgentID, keep)
		if err != nil {
			return err
		}
		return attach(c, k)
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return errors.New("superpower shell needs an interactive terminal (use superpower exec in scripts)")
	}
	sh, err := openShell(c, ag, "cli")
	if err != nil {
		return err
	}
	defer sh.close()
	fmt.Fprintf(os.Stderr, "Connected to %s (%s). Press Ctrl+] to leave.\r\n", ag.Hostname, ag.AgentID)
	return interact(sh, true)
}

func cmdShells(args []string) error {
	c, err := client()
	if err != nil {
		return err
	}
	list, err := c.shells("", len(args) > 0 && args[0] == "--all")
	if err != nil {
		return err
	}
	if len(list) == 0 {
		fmt.Println("no kept shells")
		return nil
	}
	fmt.Printf("%-28s %-16s %-34s %-10s %-10s %s\n", "ID", "NAME", "AGENT / HOST", "BY", "STATE", "LAST OUTPUT")
	for _, k := range list {
		last := "-"
		if !k.LastOutput.IsZero() {
			last = k.LastOutput.Local().Format("02 Jan 15:04")
		}
		fmt.Printf("%-28s %-16s %-34s %-10s %-10s %s\n", k.ID, k.Name, k.AgentID+" "+k.Hostname, k.User, k.State, last)
	}
	return nil
}

func cmdAttach(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: superpower attach <shell id or name>")
	}
	c, err := client()
	if err != nil {
		return err
	}
	k, err := c.findShell(args[0])
	if err != nil {
		return err
	}
	return attach(c, k)
}

func cmdClose(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: superpower close <shell id or name>")
	}
	c, err := client()
	if err != nil {
		return err
	}
	k, err := c.findShell(args[0])
	if err != nil {
		return err
	}
	if err := c.closeShell(k.ID); err != nil {
		return err
	}
	fmt.Println("closed", k.ID, k.Name)
	return nil
}

// attach joins a kept shell; leaving (Ctrl+]) keeps it running.
func attach(c *api, k keptInfo) error {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return errors.New("attach needs an interactive terminal")
	}
	ws, err := c.dialKept(k.ID)
	if err != nil {
		return err
	}
	sh := wsShell(ws, agentInfo{AgentID: k.AgentID, Hostname: k.Hostname}, k.ID)
	fmt.Fprintf(os.Stderr, "Joined kept shell %q on %s (%s). Ctrl+] leaves; the shell keeps running.\r\n", k.Name, k.Hostname, k.ID)
	defer sh.leave()
	return interact(sh, false)
}

// interact connects the local terminal to a shell until it ends or Ctrl+].
func interact(sh *shellSession, endOnLeave bool) error {
	in := int(os.Stdin.Fd())

	restoreOut := enableVT()
	defer restoreOut()
	old, err := term.MakeRaw(in)
	if err != nil {
		return err
	}
	defer term.Restore(in, old)

	cols, rows, _ := term.GetSize(int(os.Stdout.Fd()))
	if cols > 0 {
		sh.resize(cols, rows)
	}
	go func() { // window size (polled: Windows has no SIGWINCH)
		for sh.alive() {
			time.Sleep(time.Second)
			if c2, r2, err := term.GetSize(int(os.Stdout.Fd())); err == nil && (c2 != cols || r2 != rows) {
				cols, rows = c2, r2
				sh.resize(cols, rows)
			}
		}
	}()
	go func() { // keyboard → agent
		buf := make([]byte, 4096)
		for {
			n, err := os.Stdin.Read(buf)
			if err != nil {
				sh.close()
				return
			}
			if i := strings.IndexByte(string(buf[:n]), 0x1d); i >= 0 { // Ctrl+]
				if i > 0 {
					_ = sh.write(buf[:i])
				}
				if endOnLeave {
					sh.close()
				} else {
					sh.leave()
				}
				return
			}
			if sh.write(buf[:n]) != nil {
				return
			}
		}
	}()
	for { // agent → screen
		select {
		case <-sh.more:
			os.Stdout.Write(sh.take())
		case <-sh.done:
			os.Stdout.Write(sh.take())
			term.Restore(in, old)
			fmt.Fprintf(os.Stderr, "\r\n[%s]\r\n", sh.reason())
			return nil
		}
	}
}

// cmdUpdate pushes the newest agent build from the master (the console's Update
// button): superpower update --all | superpower update <agent>...
func cmdUpdate(args []string) error {
	all := len(args) == 1 && args[0] == "--all"
	if len(args) == 0 {
		return errors.New("usage: superpower update --all | superpower update <agent>...")
	}
	c, err := client()
	if err != nil {
		return err
	}
	var latest struct {
		Version      string `json:"version"`
		MinUpdatable string `json:"min_updatable"`
	}
	if err := c.call("GET", "/api/v1/agents/latest", nil, &latest); err != nil {
		return err
	}
	if latest.Version == "" {
		return errors.New("the master has no agent build to offer (dist/VERSION)")
	}
	var ids []string
	if all {
		list, err := c.agents()
		if err != nil {
			return err
		}
		for _, ag := range list {
			switch {
			case !newerVersion(latest.Version, ag.Version):
			case ag.Status != "online":
				fmt.Printf("%-18s %-24s v%-7s skipped: offline\n", ag.AgentID, ag.Hostname, ag.Version)
			case newerVersion(latest.MinUpdatable, ag.Version):
				fmt.Printf("%-18s %-24s v%-7s skipped: too old to update itself; reinstall once\n", ag.AgentID, ag.Hostname, ag.Version)
			default:
				ids = append(ids, ag.AgentID)
			}
		}
		if len(ids) == 0 {
			fmt.Printf("Nothing to update: every online agent runs v%s or cannot self-update.\n", latest.Version)
			return nil
		}
	} else {
		for _, name := range args {
			ag, err := c.resolve(name)
			if err != nil {
				return err
			}
			ids = append(ids, ag.AgentID)
		}
	}
	var out struct {
		Results map[string]string `json:"results"`
	}
	if err := c.call("POST", "/api/v1/agents/update", map[string]any{"agent_ids": ids}, &out); err != nil {
		return err
	}
	for _, id := range ids {
		fmt.Printf("%-18s %s\n", id, out.Results[id])
	}
	fmt.Printf("Waiting for the agents to come back on v%s (each restarts once, ~5 s) ...\n", latest.Version)
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		time.Sleep(5 * time.Second)
		list, err := c.agents()
		if err != nil {
			continue
		}
		done := 0
		for _, ag := range list {
			for _, id := range ids {
				if ag.AgentID == id && ag.Status == "online" && !newerVersion(latest.Version, ag.Version) {
					done++
				}
			}
		}
		if done == len(ids) {
			fmt.Printf("All %d updated to v%s and online.\n", done, latest.Version)
			return nil
		}
	}
	list, _ := c.agents()
	for _, ag := range list {
		for _, id := range ids {
			if ag.AgentID == id {
				fmt.Printf("%-18s %-24s v%-7s %s\n", ag.AgentID, ag.Hostname, ag.Version, ag.Status)
			}
		}
	}
	return errors.New("not all agents are back on the new version yet; check the console (agents ≥1.7.2 roll back by themselves if an update fails)")
}

// newerVersion reports whether dotted version a is newer than b.
func newerVersion(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			return x > y
		}
	}
	return false
}
