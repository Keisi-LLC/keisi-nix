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
	// Build asks `build <app>` and Backup `backup <app>`, as Live does; a
	// server from before these requests is ErrOldServer.
	Build(ctx context.Context, target, app string) ([]byte, error)
	Backup(ctx context.Context, target, app string) ([]byte, error)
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

// ErrOldServer is a server that refused a read-only request (exit 2): its
// keisi-receive-hub is from before there was one.
var ErrOldServer = errors.New("the server does not know this request")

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

// ask sends a request without input and returns what the server answered, at
// most 4 KiB of each stream, and its exit status (255: ssh's own failure).
func (r *SSHRemote) ask(ctx context.Context, target, verb, app string) (stdout, stderr []byte, status int, err error) {
	if _, err := ParseAppName(app); err != nil {
		return nil, nil, -1, err
	}
	ctx, cancel := context.WithTimeout(ctx, LiveTimeout)
	defer cancel()
	cmd, err := r.command(ctx, target, verb+" "+app)
	if err != nil {
		return nil, nil, -1, err
	}
	out, msg := capped{max: 4096}, capped{max: 4096}
	cmd.Stdin = nil // /dev/null
	cmd.Stdout, cmd.Stderr = &out, &msg
	err = cmd.Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return out.Bytes(), msg.Bytes(), 0, nil
	case errors.As(err, &ee) && ee.Exited():
		return out.Bytes(), msg.Bytes(), ee.ExitCode(), nil
	}
	return nil, nil, -1, ErrRemote
}

// Live implements Remote.
func (r *SSHRemote) Live(ctx context.Context, target, app string) ([]byte, error) {
	reply, _, status, err := r.ask(ctx, target, "live", app)
	if err == nil && status != 0 {
		return nil, ErrRemote
	}
	return reply, err
}

// askNew asks one of the requests that an older server refuses.
func (r *SSHRemote) askNew(ctx context.Context, target, verb, app string) ([]byte, error) {
	reply, _, status, err := r.ask(ctx, target, verb, app)
	switch {
	case err != nil:
		return nil, err
	case status == 2:
		return nil, ErrOldServer
	case status != 0:
		return nil, ErrRemote
	}
	return reply, nil
}

// Build implements Remote.
func (r *SSHRemote) Build(ctx context.Context, target, app string) ([]byte, error) {
	return r.askNew(ctx, target, "build", app)
}

// Backup implements Remote.
func (r *SSHRemote) Backup(ctx context.Context, target, app string) ([]byte, error) {
	return r.askNew(ctx, target, "backup", app)
}

// Nonce implements Remote.
func (r *SSHRemote) Nonce(ctx context.Context, target, app string) ([]byte, []byte, int, error) {
	return r.ask(ctx, target, "nonce", app)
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

// errBadReply is an answer that is not exactly one of those a request has.
var errBadReply = errors.New("the server gave an unexpected answer")

var buildReplyRe = regexp.MustCompile(`^keisi-build ([a-z][a-z0-9-]{0,31}) (?:none|unknown|([0-9a-f]{40}) ([v0-9.]{1,20}) ([0-9TZ:-]{20}) ([0-9a-f]{64}))\n$`)

// parseBuild checks the reply to `build <app>` as strictly as ParseLive does
// that to `live`: exactly one of
//
//	keisi-build <app> <commit> <tag> <when> <sha256>
//	keisi-build <app> none
//	keisi-build <app> unknown
//
// sha is the SHA-256 of the binary that is installed there; "" for the last
// two.
func parseBuild(app string, reply []byte) (l review.LiveState, sha string, err error) {
	m := buildReplyRe.FindStringSubmatch(string(reply))
	switch {
	case m == nil || m[1] != app:
		return review.LiveState{}, "", errBadReply
	case m[2] == "" && strings.HasSuffix(string(reply), " none\n"):
		return review.LiveState{Kind: review.LiveNone}, "", nil
	case m[2] == "":
		return review.LiveState{Kind: review.LiveUnknown}, "", nil
	}
	l = review.LiveState{Kind: review.LiveCommit, Commit: m[2], Tag: m[3], When: m[4]}
	if l.Validate() != nil {
		return review.LiveState{}, "", errBadReply
	}
	return l, m[5], nil
}

// askBuild asks a target exactly which binary it runs for app.
func askBuild(ctx context.Context, rm Remote, target, app string) (review.LiveState, string, error) {
	reply, err := rm.Build(ctx, target, app)
	if err != nil {
		return review.LiveState{}, "", err
	}
	return parseBuild(app, reply)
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
