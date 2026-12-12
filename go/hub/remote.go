package hub

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"keisi.dev/keisi-nix/go/approve"
	"keisi.dev/keisi-nix/go/review"
)

// Remote is how the hub talks to a server's shiphub user. The ssh
// implementation is SSHRemote; unit tests use a fake.
type Remote interface {
	// Live asks `live <app>` and returns the reply (stdout), unparsed.
	Live(ctx context.Context, target, app string) ([]byte, error)
	// Nonce asks `nonce <app>`. It returns the reply (stdout), what the
	// server wrote to stderr, and ssh's exit status (255: ssh's own
	// failure); err only when ssh could not be run or did not finish.
	Nonce(ctx context.Context, target, app string) (reply, msg []byte, status int, err error)
	// Deploy sends an `approved ...` request line with the binary on stdin,
	// writing the server's output (stdout and stderr) to out. It returns
	// ssh's exit status (the server's, or 255 for ssh's own failures).
	Deploy(ctx context.Context, target, line string, bin io.Reader, out io.Writer) (int, error)
	// DeployAutomatic sends an `auto ...` request, which no key approved. It
	// must refuse every app and target but the configured automatic ones;
	// otherwise as Deploy.
	DeployAutomatic(ctx context.Context, target string, req AutoRequest, bin io.Reader, out io.Writer) (int, error)
}

// AutoRequest is a deploy nobody approved:
//
//	auto <app> <sha256> <commit> <tag> <expect>
//
// Only a server with keisi.shipHub.automatic takes one. Expect is the commit
// that is live there now: "none" and "unknown" are keisi-ship's.
type AutoRequest struct{ App, SHA256, Commit, Tag, Expect string }

// Line is the request line, or an error if a field has the wrong syntax.
func (r AutoRequest) Line() (string, error) {
	if _, err := ParseAppName(r.App); err != nil {
		return "", err
	}
	if !hex64.MatchString(r.SHA256) || !review.ValidSHA(r.Commit) || !review.ValidTag(r.Tag) || !review.ValidSHA(r.Expect) {
		return "", errors.New("bad automatic request")
	}
	return strings.Join([]string{"auto", r.App, r.SHA256, r.Commit, r.Tag, r.Expect}, " "), nil
}

// ErrRemote is a server that could not be asked at all (ssh failed to
// start, timed out, or exited non-zero for `live`).
var ErrRemote = errors.New("the server could not be reached")

// SSHRemote runs ssh as keisi-ship does, with the shiphub key and a fixed
// known_hosts file per target, an empty environment and no configuration
// files, and the request as ONE argument after "--".
type SSHRemote struct {
	SSH     string
	KeyFile string
	Targets map[string]TargetConfig
	// Automatic is, per app, the one target DeployAutomatic sends to
	// (Config.AutomaticTargets). An app that is not in it has none.
	Automatic map[string]string
}

// LiveTimeout bounds a `live` request; DeployTimeout a deploy.
const (
	LiveTimeout   = 45 * time.Second
	DeployTimeout = 30 * time.Minute
)

// args is ssh's argument list for target and the request line.
func (r *SSHRemote) args(target, line string) ([]string, error) {
	t, ok := r.Targets[target]
	if !ok || !sshHostRe.MatchString(t.Host) {
		return nil, errors.New("unknown target")
	}
	return []string{
		"-F", "none",
		"-T",
		"-o", "BatchMode=yes",
		"-o", "IdentitiesOnly=yes",
		"-i", r.KeyFile,
		"-o", "UserKnownHostsFile=" + t.KnownHostsFile,
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UpdateHostKeys=no",
		"-o", "ControlMaster=no",
		"-o", "ControlPath=none",
		"-o", "ForwardAgent=no",
		"-o", "ForwardX11=no",
		"-o", "ClearAllForwardings=yes",
		"-o", "ConnectTimeout=15",
		"-o", "ServerAliveInterval=15",
		"-o", "ServerAliveCountMax=4",
		"-o", "LogLevel=ERROR",
		"shiphub@" + t.Host,
		"--",
		line,
	}, nil
}

func (r *SSHRemote) command(ctx context.Context, target, line string) (*exec.Cmd, error) {
	args, err := r.args(target, line)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, r.SSH, args...)
	cmd.Env = []string{} // nothing from the hub's environment
	cmd.Dir = "/"
	cmd.WaitDelay = 5 * time.Second
	return cmd, nil
}

// Live implements Remote.
func (r *SSHRemote) Live(ctx context.Context, target, app string) ([]byte, error) {
	if _, err := ParseAppName(app); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, LiveTimeout)
	defer cancel()
	cmd, err := r.command(ctx, target, "live "+app)
	if err != nil {
		return nil, err
	}
	var stdout, stderr capped
	stdout.max, stderr.max = 4096, 4096
	cmd.Stdin = nil // /dev/null
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, ErrRemote
	}
	return stdout.Bytes(), nil
}

// Nonce implements Remote.
func (r *SSHRemote) Nonce(ctx context.Context, target, app string) ([]byte, []byte, int, error) {
	if _, err := ParseAppName(app); err != nil {
		return nil, nil, -1, err
	}
	ctx, cancel := context.WithTimeout(ctx, LiveTimeout)
	defer cancel()
	cmd, err := r.command(ctx, target, "nonce "+app)
	if err != nil {
		return nil, nil, -1, err
	}
	var stdout, stderr capped
	stdout.max, stderr.max = 4096, 4096
	cmd.Stdin = nil // /dev/null
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return stdout.Bytes(), stderr.Bytes(), 0, nil
	case errors.As(err, &ee) && ee.Exited():
		return stdout.Bytes(), stderr.Bytes(), ee.ExitCode(), nil
	}
	return nil, nil, -1, ErrRemote
}

// Deploy implements Remote.
func (r *SSHRemote) Deploy(ctx context.Context, target, line string, bin io.Reader, out io.Writer) (int, error) {
	if _, err := approve.ParseRequest(line); err != nil {
		return -1, err
	}
	return r.send(ctx, target, line, bin, out)
}

// DeployAutomatic implements Remote. The caller only asks for the configured
// target; this checks it once more, where the request leaves the hub.
func (r *SSHRemote) DeployAutomatic(ctx context.Context, target string, req AutoRequest, bin io.Reader, out io.Writer) (int, error) {
	if t, ok := r.Automatic[req.App]; !ok || t != target {
		return -1, errors.New("not this app's automatic target")
	}
	line, err := req.Line()
	if err != nil {
		return -1, err
	}
	return r.send(ctx, target, line, bin, out)
}

// send runs a deploy request.
func (r *SSHRemote) send(ctx context.Context, target, line string, bin io.Reader, out io.Writer) (int, error) {
	cmd, err := r.command(ctx, target, line)
	if err != nil {
		return -1, err
	}
	cmd.Stdin = bin
	cmd.Stdout, cmd.Stderr = out, out
	err = cmd.Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0, nil
	case errors.As(err, &ee) && ee.Exited():
		return ee.ExitCode(), nil
	case ctx.Err() != nil:
		return -1, ctx.Err()
	}
	return -1, err
}

// capped is a buffer that keeps at most max bytes and says if it lost any.
type capped struct {
	bytes.Buffer
	max  int
	lost bool
}

func (c *capped) Write(p []byte) (int, error) {
	if room := c.max - c.Len(); room > 0 {
		if len(p) > room {
			c.Buffer.Write(p[:room])
			c.lost = true
		} else {
			c.Buffer.Write(p)
		}
	} else if len(p) > 0 {
		c.lost = true
	}
	return len(p), nil
}

// askLive asks a target what is live for app, and parses the reply as
// keisi-ship does.
func askLive(ctx context.Context, rm Remote, target, app string) (review.LiveState, error) {
	reply, err := rm.Live(ctx, target, app)
	if err != nil {
		return review.LiveState{}, err
	}
	return review.ParseLive(app, reply)
}

// nonceError is a target that gave no nonce: Code is "nonce-busy" (it
// could not issue one: exit 75) or "nonce-unexpected" (any other answer);
// Msg is for the review page (scrubbed).
type nonceError struct{ Code, Msg string }

func (e *nonceError) Error() string { return e.Msg }

var nonceReplyRe = regexp.MustCompile(`^keisi-nonce ([a-z][a-z0-9-]{0,31}) ([0-9a-f]{32})\n$`)

// askNonce asks a target for a nonce for app. The reply must be exactly
// "keisi-nonce <app> <32 lowercase hex>\n" for the app asked.
func askNonce(ctx context.Context, rm Remote, target, app string) (string, error) {
	reply, msg, status, err := rm.Nonce(ctx, target, app)
	if err != nil {
		return "", err
	}
	said := strings.TrimSpace(string(review.Scrub(msg, "", false)))
	if len(said) > 300 {
		said = said[:300] + "..."
	}
	switch status {
	case 0:
	case 255:
		return "", ErrRemote
	case 75:
		m := target + " could not issue a nonce for " + app + " right now (too many unused ones, or its lock is busy). Nothing was prepared. Try again in a minute."
		if said != "" {
			m += " It said: " + said
		}
		return "", &nonceError{"nonce-busy", m}
	default:
		m := fmt.Sprintf("%s gave an unexpected answer when asked for a nonce (exit %d). Nothing was prepared.", target, status)
		if said != "" {
			m += " It said: " + said
		}
		return "", &nonceError{"nonce-unexpected", m}
	}
	m := nonceReplyRe.FindSubmatch(reply)
	if m == nil || string(m[1]) != app {
		return "", &nonceError{"nonce-unexpected", target + " gave an unexpected answer when asked for a nonce. Nothing was prepared."}
	}
	return string(m[2]), nil
}

// CheckReadable reports whether path names a readable regular file.
func CheckReadable(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	return nil
}
