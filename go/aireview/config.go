package aireview

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"keisi.dev/keisi-nix/go/aireview/client"
)

// Config is keisi-hub-review's configuration: one JSON file rendered by
// modules/hub-review.nix, read strictly: an unknown field, a missing one, a
// field given twice or a bad value is an error and the service does not
// start.
type Config struct {
	Reviewers []ReviewerConfig `json:"reviewers"`
	// Summarizer is the id of the reviewer that writes summaries, or "".
	Summarizer string `json:"summarizer"`
	// Proxy is the CONNECT proxy every provider is reached through,
	// "http://<loopback address>:<port>" (keisi-egress). Required: there is
	// no direct way out.
	Proxy string `json:"proxy"`
	// StateDir holds the day's run count.
	StateDir string `json:"stateDir"`
	// RuntimeDir is where each Claude Code run gets its empty directory.
	RuntimeDir string `json:"runtimeDir"`
	// ClaudeCode is the absolute path of the claude binary, "" when no
	// reviewer needs it.
	ClaudeCode string `json:"claudeCode"`
	// DailyLimit is how many runs may start per UTC day.
	DailyLimit int `json:"dailyLimit"`
	// InputLimit is the largest diff plus files, in bytes.
	InputLimit int `json:"inputLimit"`
	// MaxConcurrent is how many runs go on at once; more wait.
	MaxConcurrent int `json:"maxConcurrent"`
	// TimeoutSeconds bounds one run, waiting included.
	TimeoutSeconds int `json:"timeoutSeconds"`

	// TestBaseURL is for tests only: an https URL that stands in for every
	// provider. "" in production.
	TestBaseURL string `json:"testBaseURL"`
}

// Kinds of reviewer.
const (
	KindAnthropic  = "anthropic"   // Claude, through the Messages API
	KindOpenAI     = "openai"      // GPT, through the Responses API
	KindClaudeCode = "claude-code" // Claude, through Claude Code and a subscription
)

// ReviewerConfig is one reviewer.
type ReviewerConfig struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"`
	// Model is the provider's model id, or "" for DefaultModel of the kind.
	Model string `json:"model"`
	// CredentialFile holds the API key (or, for claude-code, the token from
	// `claude setup-token`).
	CredentialFile string `json:"credentialFile"`
}

// DefaultModel is the model of a reviewer whose configuration names none.
func DefaultModel(kind string) string {
	switch kind {
	case KindAnthropic, KindClaudeCode:
		// The current Opus, and Anthropic's recommended default:
		// https://platform.claude.com/docs/en/about-claude/models/overview
		return "claude-opus-5-5"
	case KindOpenAI:
		// "If you're not sure where to start, use GPT-6.3 Astra, our flagship
		// model for complex reasoning and coding."
		// https://developers.openai.com/api/docs/models (read 2026-12-11)
		return "gpt-6.3-astra"
	}
	return ""
}

// modelRe: a model id goes into a request body and, for Claude Code, onto a
// command line, so it cannot start with '-'. "[1m]" is Claude Code's way to
// ask for the 1M-token window.
var modelRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}(\[1m\])?$`)

const (
	maxConfig    = 1 << 20
	maxReviewers = 8
)

// LoadConfig reads and checks the configuration file.
func LoadConfig(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfig+1))
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if len(data) > maxConfig {
		return nil, errors.New("config: larger than 1 MiB")
	}
	return ParseConfig(data)
}

// ParseConfig parses and checks a configuration.
func ParseConfig(data []byte) (*Config, error) {
	var c Config
	if err := client.DecodeStrict(data, &c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return &c, nil
}

func absClean(p string) bool { return filepath.IsAbs(p) && filepath.Clean(p) == p && p != "/" }

// Validate checks every value.
func (c *Config) Validate() error {
	if len(c.Reviewers) == 0 || len(c.Reviewers) > maxReviewers {
		return fmt.Errorf("reviewers: 1 to %d", maxReviewers)
	}
	ids, names := map[string]bool{}, map[string]bool{}
	claudeCode := false
	for _, r := range c.Reviewers {
		switch {
		case !client.ValidID(r.ID):
			return fmt.Errorf("reviewer %q: bad id", r.ID)
		case ids[r.ID]:
			return fmt.Errorf("reviewer %s is listed twice", r.ID)
		case !client.ValidName(r.Name) || names[r.Name]:
			return fmt.Errorf("reviewer %s: bad name, or one used twice", r.ID)
		case DefaultModel(r.Kind) == "":
			return fmt.Errorf("reviewer %s: kind must be anthropic, openai or claude-code", r.ID)
		case r.Model != "" && !modelRe.MatchString(r.Model):
			return fmt.Errorf("reviewer %s: bad model", r.ID)
		case strings.HasSuffix(r.Model, "]") && r.Kind != KindClaudeCode:
			return fmt.Errorf("reviewer %s: only claude-code takes a [1m] model", r.ID)
		case !absClean(r.CredentialFile):
			return fmt.Errorf("reviewer %s: credentialFile must be an absolute, clean path", r.ID)
		}
		ids[r.ID], names[r.Name] = true, true
		claudeCode = claudeCode || r.Kind == KindClaudeCode
	}
	if c.Summarizer != "" && !ids[c.Summarizer] {
		return errors.New("summarizer is not one of the reviewers")
	}
	if _, err := parseProxy(c.Proxy); err != nil {
		return err
	}
	if !absClean(c.StateDir) || !absClean(c.RuntimeDir) {
		return errors.New("stateDir and runtimeDir must be absolute, clean paths")
	}
	if claudeCode != (c.ClaudeCode != "") || c.ClaudeCode != "" && !absClean(c.ClaudeCode) {
		return errors.New("claudeCode must be an absolute path when a reviewer is of that kind, and \"\" otherwise")
	}
	if c.DailyLimit < 1 || c.DailyLimit > 10000 {
		return errors.New("dailyLimit must be 1 to 10000")
	}
	if c.InputLimit < 1000 || c.InputLimit > client.HardInputLimit {
		return fmt.Errorf("inputLimit must be 1000 to %d", client.HardInputLimit)
	}
	if c.MaxConcurrent < 1 || c.MaxConcurrent > 16 {
		return errors.New("maxConcurrent must be 1 to 16")
	}
	if c.TimeoutSeconds < 1 || c.TimeoutSeconds > 1800 {
		return errors.New("timeoutSeconds must be 1 to 1800")
	}
	if c.TestBaseURL != "" {
		if _, err := parseTestBaseURL(c.TestBaseURL); err != nil {
			return err
		}
	}
	return nil
}

// parseProxy: an http proxy on a loopback IP address, and nothing else.
func parseProxy(s string) (*url.URL, error) {
	bad := errors.New("proxy must be http://<loopback address>:<port>")
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, bad
	}
	ap, err := netip.ParseAddrPort(u.Host)
	if err != nil || !ap.Addr().IsLoopback() || ap.Port() == 0 {
		return nil, bad
	}
	return u, nil
}

func parseTestBaseURL(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("testBaseURL must be https://<host>[:<port>]")
	}
	return u, nil
}

// ReadCredential reads a file holding one secret word, with at most one
// trailing newline. Neither the value nor what is wrong with it is ever in
// an error.
func ReadCredential(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("cannot open %s", path)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(b) > 4096 {
		return "", fmt.Errorf("cannot read %s, or it is larger than 4 KiB", path)
	}
	s := strings.TrimSuffix(string(b), "\n")
	if len(s) < minCredential {
		return "", fmt.Errorf("%s does not hold a credential", path)
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] > 0x7e {
			return "", fmt.Errorf("%s does not hold one word of printable ASCII", path)
		}
	}
	return s, nil
}
