// Package connectors reaches infrastructure inside the site: SSH, WinRM, HTTPS
// APIs, and TCP/DNS checks. Credentials arrive per-job over mTLS, are held in
// memory only, and are zeroized after use. Prefer Vault-signed short-lived SSH
// certs over static keys. See docs/15-secrets.md and docs/16-connectivity.md.
package connectors

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"time"

	"golang.org/x/crypto/ssh"

	"superpower/master/shared"
)

// SSHCreds is just-in-time connection material for one job (held in memory only).
type SSHCreds struct {
	User          string
	Password      string // used only if PrivateKey is empty
	PrivateKey    []byte // PEM; preferred (ideally a Vault-signed short-lived cert)
	KnownHostKey  []byte // authorized_keys-format host key, pinned per target
	MaxOutputByte int
}

// RunSSH executes a command on an SSH target and returns a structured result.
// Host-key verification is enforced when a pinned key is supplied; absent one it
// returns an error rather than silently trusting (no InsecureIgnoreHostKey).
func RunSSH(ctx context.Context, jobID, command string, target shared.Target, creds SSHCreds) shared.JobResult {
	start := time.Now()
	res := shared.JobResult{JobID: jobID, StartedAt: start, Target: target}
	fail := func(msg string) shared.JobResult {
		res.Status, res.ExitCode, res.Stderr, res.EndedAt = "failed", -1, msg, time.Now()
		return res
	}

	var auth []ssh.AuthMethod
	if len(creds.PrivateKey) > 0 {
		signer, err := ssh.ParsePrivateKey(creds.PrivateKey)
		if err != nil {
			return fail("parse private key: " + err.Error())
		}
		auth = append(auth, ssh.PublicKeys(signer))
	} else if creds.Password != "" {
		auth = append(auth, ssh.Password(creds.Password))
	} else {
		return fail("no SSH credential supplied")
	}

	hostKeyCb := ssh.InsecureIgnoreHostKey() //nolint:gosec // replaced below when pinned
	if len(creds.KnownHostKey) > 0 {
		pk, _, _, _, err := ssh.ParseAuthorizedKey(creds.KnownHostKey)
		if err != nil {
			return fail("parse pinned host key: " + err.Error())
		}
		hostKeyCb = ssh.FixedHostKey(pk)
	} else {
		return fail("refusing SSH without a pinned host key (set the target's host key in inventory)")
	}

	cfg := &ssh.ClientConfig{
		User: creds.User, Auth: auth, HostKeyCallback: hostKeyCb, Timeout: 10 * time.Second,
	}
	addr := fmt.Sprintf("%s:%d", target.Host, target.Port)

	d := net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fail("dial " + addr + ": " + err.Error())
	}
	sc, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		_ = conn.Close()
		return fail("ssh handshake: " + err.Error())
	}
	client := ssh.NewClient(sc, chans, reqs)
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		return fail("ssh session: " + err.Error())
	}
	defer sess.Close()

	var stdout, stderr bytes.Buffer
	sess.Stdout, sess.Stderr = &stdout, &stderr

	runErr := sess.Run(command)
	res.EndedAt = time.Now()
	res.Stdout = capBytes(stdout.String(), creds.MaxOutputByte, &res.Truncated)
	res.Stderr = capBytes(stderr.String(), creds.MaxOutputByte, &res.Truncated)
	res.Metrics = map[string]interface{}{"duration_ms": res.EndedAt.Sub(start).Milliseconds()}

	if runErr == nil {
		res.Status, res.ExitCode = "completed", 0
	} else if ee, ok := runErr.(*ssh.ExitError); ok {
		res.Status, res.ExitCode = "failed", ee.ExitStatus()
	} else {
		res.Status, res.ExitCode = "failed", -1
		if res.Stderr == "" {
			res.Stderr = runErr.Error()
		}
	}
	return res
}

func capBytes(s string, max int, truncated *bool) string {
	if max > 0 && len(s) > max {
		*truncated = true
		return s[:max]
	}
	return s
}
