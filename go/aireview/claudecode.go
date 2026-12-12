package aireview

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"keisi.dev/keisi-nix/go/aireview/client"
)

// claudeCode asks Claude through the operator's own Claude subscription, by
// running the unmodified Claude Code program once per question, as the
// subscription's terms want it: the token from `claude setup-token` is given
// to that program and never sent to the API from here.
//
// The flags and variables were checked against the packaged 2.1.223's
// --help and what it sends to a fake API (claudecode_test.go runs the real
// binary when KEISI_TEST_CLAUDE names one), and against
// https://code.claude.com/docs/en/cli-reference, .../env-vars and
// .../headless. --bare would turn more off in one go but ignores the token.
type claudeCode struct {
	self   string // this program, for RunSandboxed
	bin    string
	runDir string
	token  string
	model  string
	proxy  string
	base   string // test only: ANTHROPIC_BASE_URL
	// extraEnv is for tests (a test certificate).
	extraEnv []string
}

// claudeArgs is the command line. Nothing in it comes from the request: the
// question goes in on stdin.
func claudeArgs(model string, p prompt) []string {
	return []string{
		"--print",
		"--output-format", "json",
		"--json-schema", string(p.schema),
		"--system-prompt", p.system,
		"--model", model,
		"--effort", p.effort,
		// No built-in tool, no MCP server, no slash command or skill, no
		// settings file (and so no hook or plugin), no browser, nothing
		// kept. What is left is one internal tool with which the model
		// hands in the document.
		"--tools", "",
		"--strict-mcp-config",
		"--disable-slash-commands",
		"--setting-sources", "",
		"--no-chrome",
		"--no-session-persistence",
		"--permission-mode", "dontAsk",
	}
}

// claudeEnv is the whole environment of the program.
func (b *claudeCode) claudeEnv(dir string) []string {
	env := []string{
		"CLAUDE_CODE_OAUTH_TOKEN=" + b.token,
		"HOME=" + dir + "/home",
		"CLAUDE_CONFIG_DIR=" + dir + "/home/.claude",
		"TMPDIR=" + dir + "/tmp",
		"CLAUDE_CODE_TMPDIR=" + dir + "/tmp",
		"LANG=C.UTF-8",
		"TZ=UTC",
		"NO_COLOR=1",
		// "@/path" in the prompt must stay text, not become the file's
		// content (see sandbox.go). The second one does the same in newer
		// versions.
		"CLAUDE_CODE_DISABLE_ATTACHMENTS=1",
		"CLAUDE_CODE_DISABLE_FILE_MENTIONS=1",
		"CLAUDE_CODE_DISABLE_CLAUDE_MDS=1",
		"CLAUDE_CODE_DISABLE_AUTO_MEMORY=1",
		"CLAUDE_CODE_DISABLE_POLICY_SKILLS=1",
		"CLAUDE_CODE_DISABLE_BUNDLED_SKILLS=1",
		"CLAUDE_CODE_DISABLE_GIT_INSTRUCTIONS=1",
		"CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL=1",
		"ENABLE_CLAUDEAI_MCP_SERVERS=false",
		// Only the requests for this answer: no updates, telemetry, error
		// reports or feature flags (the proxy would refuse their hosts too).
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1",
		"DISABLE_TELEMETRY=1",
		"DISABLE_ERROR_REPORTING=1",
		"DISABLE_AUTOUPDATER=1",
		"DISABLE_UPDATES=1",
		// A change that does not fit is too large, never summed up and
		// reviewed as a summary.
		"DISABLE_COMPACT=1",
		"DISABLE_AUTO_COMPACT=1",
		"CLAUDE_CODE_MAX_RETRIES=3",
		"MAX_STRUCTURED_OUTPUT_RETRIES=3",
	}
	if b.proxy != "" {
		env = append(env, "HTTPS_PROXY="+b.proxy, "https_proxy="+b.proxy)
	}
	if b.base != "" {
		env = append(env, "ANTHROPIC_BASE_URL="+b.base)
	}
	return append(env, b.extraEnv...)
}

// atSign stands in for '@' in what Claude Code gets. The program gives '@'
// a meaning in a prompt, turned off above; without one in it, it has none
// to give. U+FF20, the full-width form.
const atSign = "＠"

const atNote = "\n\nIn the user message every at sign is written as " + atSign +
	" (U+FF20), for technical reasons. Read it as an ordinary at sign; it is not a finding."

func (b *claudeCode) ask(ctx context.Context, p prompt) ([]byte, error) {
	p.system += atNote
	p.user = strings.ReplaceAll(p.user, "@", atSign)

	dir, err := os.MkdirTemp(b.runDir, "run-")
	if err != nil {
		return nil, fail(client.CodeUnavailable, "cannot make the run's directory")
	}
	defer os.RemoveAll(dir)
	for _, d := range []string{"/home", "/home/.claude", "/tmp", "/cwd"} {
		if err := os.Mkdir(dir+d, 0o700); err != nil {
			return nil, fail(client.CodeUnavailable, "cannot make the run's directory")
		}
	}

	cmd := exec.CommandContext(ctx, b.self, append([]string{SandboxArg, dir, b.bin}, claudeArgs(b.model, p)...)...)
	cmd.Dir = dir + "/cwd"
	cmd.Env = b.claudeEnv(dir)
	cmd.Stdin = strings.NewReader(p.user)
	out := &capped{max: maxReply}
	cmd.Stdout = out
	errOut := &capped{max: 4096}
	cmd.Stderr = errOut
	// Its own process group, all of which goes when the run ends.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	runErr := cmd.Run()
	if cmd.Process != nil {
		syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	if ctx.Err() != nil {
		return nil, fail(client.CodeTimeout, "no complete answer in time, or the hub went away")
	}
	if bytes.Contains(errOut.Bytes(), []byte(SandboxFailed)) {
		return nil, fail(client.CodeUnavailable, "the sandbox for Claude Code could not be set up")
	}
	if out.over {
		return nil, badReply("Claude Code's output is too large")
	}
	return readClaudeCode(out.Bytes(), runErr)
}

// SandboxFailed starts the line keisi-hub-review run-sandboxed writes when it
// fails before the program has started.
const SandboxFailed = "keisi-hub-review sandbox: "

// capped keeps the first max bytes written to it and notes that there were
// more. It never fails a write, so the program is not killed by a full pipe.
type capped struct {
	bytes.Buffer
	max  int
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	n := len(p)
	if room := c.max - c.Len(); n > room {
		c.over = true
		p = p[:room]
	}
	c.Buffer.Write(p)
	return n, nil
}

// claudeResult is the one JSON object --output-format json prints
// (SDKResultMessage, https://code.claude.com/docs/en/agent-sdk/typescript).
// Unknown fields are ignored. "subtype" is "success" for API errors too:
// is_error is what tells.
type claudeResult struct {
	Type             string          `json:"type"`
	Subtype          string          `json:"subtype"`
	IsError          *bool           `json:"is_error"`
	APIErrorStatus   *int            `json:"api_error_status"`
	StopReason       string          `json:"stop_reason"`
	TerminalReason   string          `json:"terminal_reason"`
	StructuredOutput json.RawMessage `json:"structured_output"`
}

// readClaudeCode returns the document of a run that ended without any kind
// of error.
func readClaudeCode(out []byte, runErr error) ([]byte, error) {
	var r claudeResult
	if err := json.Unmarshal(out, &r); err != nil || r.Type != "result" || r.IsError == nil {
		var ee *exec.ExitError
		if runErr != nil && !errors.As(runErr, &ee) {
			return nil, fail(client.CodeUnavailable, "Claude Code could not be started")
		}
		if runErr != nil {
			return nil, fail(client.CodeUnavailable, "Claude Code failed without a result")
		}
		return nil, badReply("Claude Code's output is not a result")
	}
	detail := "Claude Code: " + errorWords(r.Subtype, r.TerminalReason)
	if r.StopReason == "refusal" {
		return nil, fail(client.CodeRefused, "the model declined")
	}
	if *r.IsError || r.Subtype != "success" || runErr != nil {
		if st := r.APIErrorStatus; st != nil {
			switch {
			case *st == 401 || *st == 403:
				return nil, fail(client.CodeAuth, detail)
			case *st == 402 || *st == 429:
				return nil, fail(client.CodeLimit, detail)
			case *st == 413:
				return nil, fail(client.CodeTooLarge, detail)
			}
			return nil, fail(client.CodeUnavailable, detail)
		}
		switch r.TerminalReason {
		case "prompt_too_long", "blocking_limit", "rapid_refill_breaker":
			return nil, fail(client.CodeTooLarge, detail)
		}
		if r.Subtype == "error_max_structured_output_retries" || r.TerminalReason == "structured_output_retry_exhausted" {
			return nil, badReply(detail)
		}
		return nil, fail(client.CodeUnavailable, detail)
	}
	if r.TerminalReason != "" && r.TerminalReason != "completed" {
		return nil, badReply(detail)
	}
	switch r.StopReason {
	case "end_turn", "tool_use", "stop_sequence", "":
		// tool_use: the document was handed in and the program stopped there.
	default:
		return nil, badReply("Claude Code: the answer was cut short")
	}
	if len(r.StructuredOutput) == 0 || bytes.Equal(r.StructuredOutput, []byte("null")) {
		return nil, badReply("Claude Code returned no document")
	}
	return r.StructuredOutput, nil
}

// clearRunDir removes what an earlier process of this service left behind.
func clearRunDir(dir string) error {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "run-") {
			if err := os.RemoveAll(dir + "/" + e.Name()); err != nil {
				return err
			}
		}
	}
	return nil
}
