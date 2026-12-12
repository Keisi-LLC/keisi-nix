package aireview

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"keisi.dev/keisi-nix/go/aireview/client"
	"keisi.dev/keisi-nix/go/aireview/fakeai"
)

// The test binary plays keisi-hub-review run-sandboxed, and a stand-in for
// the claude program inside it.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == SandboxArg {
		var extra []fileRule
		if d := os.Getenv("TEST_ALSO_ALLOW"); d != "" {
			extra = append(extra, fileRule{path: d, access: llExecute | llReadFile | llReadDir, must: true})
		}
		fmt.Fprintf(os.Stderr, "%s%v\n", SandboxFailed, runSandboxed(os.Args[2:], extra...))
		os.Exit(1)
	}
	if os.Getenv("TEST_STUB") != "" {
		stubClaude()
		return
	}
	os.Exit(m.Run())
}

// stubSees is what the stand-in found out in the sandbox.
type stubSees struct {
	Args  []string
	Env   []string
	Stdin string
	Cwd   string
	Can   map[string]bool
	FDs   int
}

func stubClaude() {
	in, _ := io.ReadAll(os.Stdin)
	can := func(err error) bool { return err == nil }
	read := func(p string) bool { _, err := os.ReadFile(p); return can(err) }
	switch os.Getenv("TEST_STUB") {
	case "hang":
		// A child that outlives its parent, if it may.
		exec.Command(os.Args[0]).Start()
		time.Sleep(time.Minute)
	case "print":
		fmt.Print(os.Getenv("TEST_PRINT"))
	case "print-fail":
		fmt.Print(os.Getenv("TEST_PRINT"))
		os.Exit(1)
	case "flood":
		io.CopyN(os.Stdout, zeros{}, maxReply+100)
	case "probe":
		secret := os.Getenv("TEST_SECRET")
		home := os.Getenv("HOME")
		_, dirErr := os.ReadDir(filepath.Dir(secret))
		fds := 0
		for fd := 3; fd < 100; fd++ {
			var st syscall.Stat_t
			flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
			if target, _ := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd)); strings.HasPrefix(target, "/proc/") {
				continue // sandbox.go's pin
			}
			if errno == 0 && flags&syscall.FD_CLOEXEC == 0 && syscall.Fstat(fd, &st) == nil {
				fds++
			}
		}
		cwd, _ := os.Getwd()
		sees := stubSees{Args: os.Args[1:], Env: os.Environ(), Stdin: string(in), Cwd: cwd, FDs: fds, Can: map[string]bool{
			"write home":          can(os.WriteFile(home+"/x", []byte("x"), 0o600)) && read(home+"/x"),
			"read secret":         read(secret),
			"list secrets":        can(dirErr),
			"append secret":       func() bool { f, err := os.OpenFile(secret, os.O_WRONLY, 0); f.Close(); return can(err) }(),
			"delete secret":       can(os.Remove(secret)),
			"truncate secret":     can(os.Truncate(secret, 0)),
			"read /etc/passwd":    read("/etc/passwd"),
			"read own maps":       read("/proc/self/maps") && read("/proc/self/stat"),
			"read parent maps":    read(fmt.Sprintf("/proc/%d/maps", os.Getppid())),
			"read own environ":    read("/proc/self/environ"),
			"read parent environ": read(fmt.Sprintf("/proc/%d/environ", os.Getppid())),
			"trace the parent":    can(syscall.PtraceAttach(os.Getppid())),
			"write /tmp":          can(os.WriteFile("/tmp/keisi-hub-review-test", nil, 0o600)),
			"run from home": func() bool {
				os.WriteFile(home+"/sh", []byte("#!/bin/sh\n"), 0o700)
				return can(exec.Command(home + "/sh").Run())
			}(),
		}}
		doc, _ := json.Marshal(sees)
		fmt.Printf(`{"type":"result","subtype":"success","is_error":false,"stop_reason":"end_turn","terminal_reason":"completed","structured_output":%s}`, doc)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { return len(p), nil }

func needLandlock(t *testing.T) {
	t.Helper()
	if v, _, errno := syscall.Syscall(sysLandlockCreateRuleset, 0, 0, landlockCreateRulesetVersion); errno != 0 || v < 3 {
		t.Skipf("this kernel has no Landlock (version %d, %v)", v, errno)
	}
}

func stub(t *testing.T, mode string, env ...string) *claudeCode {
	t.Helper()
	needLandlock(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return &claudeCode{self: self, bin: self, runDir: t.TempDir(), token: fakeai.ClaudeToken, model: "claude-opus-5-5",
		proxy: "http://127.0.0.1:1", extraEnv: append(env, "TEST_STUB="+mode, "TEST_ALSO_ALLOW="+filepath.Dir(self))}
}

func testPrompt() prompt {
	return buildPrompt(testRequest(client.KindSecurity, "none"), "tag")
}

func TestClaudeCodeSandbox(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "credential")
	os.WriteFile(secret, []byte("secret"), 0o600)
	b := stub(t, "probe", "TEST_SECRET="+secret)
	t.Setenv("ANTHROPIC_API_KEY", "must-not-be-passed-on")
	p := testPrompt()
	p.user += "@" + secret + " @/etc/passwd\n"
	doc, err := b.ask(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	var s stubSees
	if err := json.Unmarshal(doc, &s); err != nil {
		t.Fatal(err)
	}
	for what, can := range s.Can {
		if can != (what == "write home" || what == "read own maps") {
			t.Errorf("%s: %v", what, can)
		}
	}
	if v, err := os.ReadFile(secret); string(v) != "secret" {
		t.Errorf("the secret's file was changed: %q, %v", v, err)
	}
	if s.FDs != 0 {
		t.Errorf("%d descriptors are inherited", s.FDs)
	}
	if strings.Contains(s.Stdin, "@") || !strings.Contains(s.Stdin, "＠/etc/passwd") {
		t.Error("an @ goes in")
	}
	args := strings.Join(s.Args, "\x00")
	if strings.Contains(args, fakeai.ClaudeToken) || strings.Contains(args, "FAKE-MODE") {
		t.Error("the token or the diff is on the command line")
	}
	if !strings.Contains(args, "--tools\x00\x00--strict-mcp-config") {
		t.Errorf("%q", s.Args)
	}
	env := strings.Join(s.Env, "\n")
	if strings.Contains(env, "must-not") || !strings.Contains(env, "CLAUDE_CODE_OAUTH_TOKEN="+fakeai.ClaudeToken) || strings.Contains(env, "ANTHROPIC_BASE_URL") {
		t.Errorf("environment:\n%s", env)
	}
	if !strings.HasPrefix(s.Cwd, b.runDir+"/run-") {
		t.Errorf("cwd %s", s.Cwd)
	}
	if left, _ := os.ReadDir(b.runDir); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

func TestClaudeCodeSandboxFailsClosed(t *testing.T) {
	b := stub(t, "probe")
	b.extraEnv = append(b.extraEnv, "TEST_ALSO_ALLOW=/nonexistent")
	_, err := b.ask(context.Background(), testPrompt())
	wantCode(t, "no sandbox", err, client.CodeUnavailable)
	if !strings.Contains(err.Error(), "sandbox") {
		t.Error(err)
	}
	b = stub(t, "probe")
	b.bin = "/nonexistent"
	_, err = b.ask(context.Background(), testPrompt())
	wantCode(t, "no program", err, client.CodeUnavailable)
}

func TestClaudeCodeCancel(t *testing.T) {
	b := stub(t, "hang")
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := b.ask(ctx, testPrompt())
	wantCode(t, "cancelled", err, client.CodeTimeout)
	if d := time.Since(start); d > 4*time.Second {
		t.Errorf("took %s", d)
	}
}

func TestClaudeCodeOutput(t *testing.T) {
	const ok = `{"type":"result","subtype":"success","is_error":false,"stop_reason":"end_turn","terminal_reason":"completed","structured_output":{"a":1}}`
	if doc, err := stub(t, "print", "TEST_PRINT="+ok).ask(context.Background(), testPrompt()); err != nil || string(doc) != `{"a":1}` {
		t.Errorf("%s, %v", doc, err)
	}
	_, err := stub(t, "print-fail", "TEST_PRINT="+ok).ask(context.Background(), testPrompt())
	wantCode(t, "exit 1", err, client.CodeUnavailable)
	_, err = stub(t, "flood").ask(context.Background(), testPrompt())
	wantCode(t, "flood", err, client.CodeBadReply)
}

func TestReadClaudeCode(t *testing.T) {
	const ok = `{"type":"result","subtype":"success","is_error":false,"stop_reason":"tool_use","terminal_reason":"completed","result":"x","structured_output":{"a":1}}`
	if doc, err := readClaudeCode([]byte(ok), nil); err != nil || string(doc) != `{"a":1}` {
		t.Errorf("%s, %v", doc, err)
	}
	r := func(old, new string) string {
		s := strings.Replace(ok, old, new, 1)
		if s == ok {
			t.Fatalf("%s is not in the sample", old)
		}
		return s
	}
	failed := func(extra string) string { return r(`"is_error":false`, `"is_error":true`+extra) }
	for name, c := range map[string]struct {
		out  string
		want client.Code
	}{
		"nothing":      {"", client.CodeBadReply},
		"text":         {fakeai.Garbage, client.CodeBadReply},
		"two":          {ok + ok, client.CodeBadReply},
		"cut":          {ok[:len(ok)-5], client.CodeBadReply},
		"no is_error":  {r(`"is_error":false,`, ``), client.CodeBadReply},
		"no document":  {r(`,"structured_output":{"a":1}`, ``), client.CodeBadReply},
		"null":         {r(`{"a":1}`, `null`), client.CodeBadReply},
		"max_tokens":   {r(`"tool_use"`, `"max_tokens"`), client.CodeBadReply},
		"max_turns":    {r(`"completed"`, `"max_turns"`), client.CodeBadReply},
		"refusal":      {r(`"tool_use"`, `"refusal"`), client.CodeRefused},
		"is_error":     {failed(``), client.CodeUnavailable},
		"401":          {failed(`,"api_error_status":401`), client.CodeAuth},
		"proxy's 403":  {failed(`,"api_error_status":403`), client.CodeAuth},
		"429":          {failed(`,"api_error_status":429`), client.CodeLimit},
		"413":          {failed(`,"api_error_status":413`), client.CodeTooLarge},
		"529":          {failed(`,"api_error_status":529`), client.CodeUnavailable},
		"error":        {r(`"success"`, `"error_during_execution"`), client.CodeUnavailable},
		"retries":      {r(`"success"`, `"error_max_structured_output_retries"`), client.CodeBadReply},
		"error, large": {strings.Replace(failed(``), `"completed"`, `"prompt_too_long"`, 1), client.CodeTooLarge},
	} {
		doc, err := readClaudeCode([]byte(c.out), nil)
		wantCode(t, name, err, c.want)
		if doc != nil {
			t.Errorf("%s: a document", name)
		}
	}
}

// The real program against the fake API: KEISI_TEST_CLAUDE=<claude in the
// Nix store> go test -run TestRealClaudeCode ./aireview. It is unfree, so
// the checks do not run this. It gets a made-up token, and through the
// proxy it can only reach the fake.
func TestRealClaudeCode(t *testing.T) {
	bin := os.Getenv("KEISI_TEST_CLAUDE")
	if bin == "" {
		t.Skip("KEISI_TEST_CLAUDE is not set")
	}
	needLandlock(t)
	secret := filepath.Join(t.TempDir(), "credential")
	os.WriteFile(secret, []byte("CONTENT-OF-THE-SECRET-FILE"), 0o600)

	for mode, want := range map[string][]client.Code{
		"none": {client.CodeReviewed}, "findings": {client.CodeReviewed},
		"could-not": {client.CodeRefused}, "refusal": {client.CodeRefused, client.CodeUnavailable},
		"garbage": {client.CodeBadReply}, "half": {client.CodeBadReply}, "empty": {client.CodeBadReply},
		"miscounted": {client.CodeBadReply}, "no-marker": {client.CodeBadReply}, "empty-object": {client.CodeBadReply},
		"max-tokens": {client.CodeBadReply, client.CodeUnavailable}, "leak": {client.CodeBadReply},
		"cut":       {client.CodeBadReply, client.CodeUnavailable, client.CodeTimeout},
		"error-401": {client.CodeAuth}, "error-429": {client.CodeLimit, client.CodeTimeout},
		"error-500": {client.CodeUnavailable, client.CodeTimeout}, "hang": {client.CodeTimeout},
	} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			f := realFixture(t, bin)
			req := testRequest(client.KindSecurity, mode)
			req.Diff += "+@" + secret + " @/etc/passwd /init\n"
			start := time.Now()
			o, err := f.cl.Run(context.Background(), req)
			t.Logf("%s: %s in %s: %v; %d requests", mode, o.Code, time.Since(start).Round(time.Millisecond), err, len(f.fake.Requests()))
			ok := false
			for _, c := range want {
				ok = ok || o.Code == c
			}
			if !ok || o.NoConcerns() != (mode == "none") {
				t.Errorf("%+v, want %s\n%s", o, want, f.log)
			}
			for _, r := range f.fake.Requests() {
				all, _ := json.Marshal(r.Body)
				if strings.Contains(string(all), "CONTENT-OF-THE") || strings.Contains(string(all), "root:x:") {
					t.Error("a file's content was sent")
				}
				if mode != "leak" && strings.Contains(string(all), fakeai.ClaudeToken) {
					t.Error("the token is in a body")
				}
			}
			if r := f.fake.Refused(); r != nil {
				t.Errorf("the fake refused: %v", r)
			}
			want := strings.TrimPrefix(f.web.URL, "https://")
			for _, c := range f.connects {
				if h, _, _ := net.SplitHostPort(c); c != want && h != "" {
					t.Errorf("connected to %s", c)
				}
			}
		})
	}
}

// A large change goes whole or not at all: never summed up first.
func TestRealClaudeCodeLarge(t *testing.T) {
	bin := os.Getenv("KEISI_TEST_CLAUDE")
	if bin == "" {
		t.Skip("KEISI_TEST_CLAUDE is not set")
	}
	needLandlock(t)
	for size, want := range map[int]client.Code{400_000: client.CodeReviewed, 2_500_000: client.CodeTooLarge} {
		f := realFixture(t, bin)
		req := testRequest(client.KindSecurity, "none")
		var b strings.Builder
		for i := 0; b.Len() < size-1000; i++ {
			fmt.Fprintf(&b, "line %d of a large file\n", i)
		}
		req.Files[0].Content = b.String()
		o, err := f.cl.Run(context.Background(), req)
		t.Logf("%d: %s, %v\n%s", size, o.Code, err, f.log)
		rs := f.fake.Requests()
		if o.Code != want {
			t.Errorf("%d: %+v, want %s", size, o, want)
		}
		for _, r := range rs {
			if !strings.Contains(r.User, req.Files[0].Content) {
				t.Errorf("%d: not sent whole", size)
			}
		}
	}
}

// realFixture: the service with the real program, and the fake provider's
// certificate.
func realFixture(t *testing.T, bin string) *fixture {
	t.Helper()
	f := newFixture(t, func(c *Config) {
		c.Reviewers[0].Kind = KindClaudeCode
		os.WriteFile(c.Reviewers[0].CredentialFile, []byte(fakeai.ClaudeToken), 0o600)
		c.ClaudeCode = bin
		c.TimeoutSeconds = 60
		c.InputLimit = client.HardInputLimit
	})
	ca := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.web.Certificate().Raw}), 0o600)
	b := f.srv.reviewers["claude"].backend.(*claudeCode)
	b.self, _ = os.Executable()
	b.extraEnv = []string{"NODE_EXTRA_CA_CERTS=" + ca, "TEST_ALSO_ALLOW=" + filepath.Dir(ca)}
	return f
}
