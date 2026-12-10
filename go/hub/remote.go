package hub

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"time"

	"keisi.dev/keisi-nix/go/approve"
	"keisi.dev/keisi-nix/go/review"
)

// Remote is how the hub talks to a server's shiphub user. The ssh
// implementation is SSHRemote; unit tests use a fake.
type Remote interface {
	// Live asks `live <app>` and returns the reply (stdout), unparsed.
	Live(ctx context.Context, target, app string) ([]byte, error)
	// Deploy sends an `approved ...` request line with the binary on stdin,
	// writing the server's output (stdout and stderr) to out. It returns
	// ssh's exit status (the server's, or 255 for ssh's own failures).
	Deploy(ctx context.Context, target, line string, bin io.Reader, out io.Writer) (int, error)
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

// Deploy implements Remote.
func (r *SSHRemote) Deploy(ctx context.Context, target, line string, bin io.Reader, out io.Writer) (int, error) {
	if _, err := approve.ParseRequest(line); err != nil {
		return -1, err
	}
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
