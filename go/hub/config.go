package hub

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"keisi.dev/keisi-nix/go/aireview/client"
	"keisi.dev/keisi-nix/go/approve"
	"keisi.dev/keisi-nix/go/checks"
	"keisi.dev/keisi-nix/go/hub/safe"
	"keisi.dev/keisi-nix/go/review"
)

// Config is keisi-hub's configuration: one JSON file (modules/hub.nix
// renders it), read strictly: an unknown field, a missing one or a bad
// value is an error and the hub does not start.
type Config struct {
	// Listen is "127.0.0.1:<port>", "[::1]:<port>" or "unix:<absolute path>".
	Listen                  string `json:"listen"`
	Origin                  string `json:"origin"`
	RPID                    string `json:"rpId"`
	RequireUserVerification bool   `json:"requireUserVerification"`
	StateDir                string `json:"stateDir"`

	Apps    map[string]AppConfig    `json:"apps"`
	Targets map[string]TargetConfig `json:"targets"`

	SSH        string `json:"ssh"`        // absolute path of the ssh binary
	SSHKeyFile string `json:"sshKeyFile"` // the shiphub key (a systemd credential)
	// GitHubTokenFiles maps a repository owner to the file holding its token.
	GitHubTokenFiles map[string]string `json:"githubTokenFiles"`
	// EnrolledKeysFile is the enrolled keys file (go/approve's format), or
	// "" for none: the enrol-only state of a first install, where the hub
	// serves /enroll and nothing that needs a session. A configured file
	// that is missing, unreadable, empty or malformed is an error.
	EnrolledKeysFile string `json:"enrolledKeysFile"`

	// PollSeconds: how often each server is asked `live`; GitHubPollSeconds:
	// how often the tags and builds of each app that ships tags are looked
	// at; AutomaticPollSeconds: how often the default branch of each
	// automatic app is.
	PollSeconds          int `json:"pollSeconds"`
	GitHubPollSeconds    int `json:"githubPollSeconds"`
	AutomaticPollSeconds int `json:"automaticPollSeconds"`

	// ReviewSocket is keisi-hub-review's unix socket (modules/hub-review.nix),
	// or "": no AI reviewers. ReviewInputLimit is that service's input limit:
	// the hub leaves files out of a request, and says which, to stay under it.
	ReviewSocket     string `json:"reviewSocket"`
	ReviewInputLimit int    `json:"reviewInputLimit"`
	// ReviewExpected are the names of the reviewers every review should have.
	// One that keisi-hub-review does not have is listed all the same, as
	// missing: its key was never set up.
	ReviewExpected []string `json:"reviewExpected"`

	// AllowLarge is keisi-ship's --allow-large for every review (default
	// false): a review GitHub truncated is shown, with what was not shown,
	// instead of refused.
	AllowLarge bool `json:"allowLarge"`

	// TestGitHubBaseURL is FOR TESTS ONLY (the NixOS VM test's fake GitHub):
	// the GitHub API root, still https and verified against the system's
	// trust store. Empty in production; modules/hub.nix sets it only from
	// services.keisi-hub.internal.testGitHubBaseURL.
	TestGitHubBaseURL string `json:"testGitHubBaseURL"`

	// Links are other tailnet tools the dashboard links to (AppShelf):
	// https://<host>[:<port>]/, at most maxLinks. The hub never contacts
	// them; the browser follows the link.
	Links []LinkConfig `json:"links"`
}

// LinkConfig is one dashboard link: a label, a host name and a port (0:
// the default, 443).
type LinkConfig struct {
	Name string `json:"name"`
	Host string `json:"host"`
	Port int    `json:"port"`
}

const maxLinks = 8

// AppConfig is one app: its repo, the targets it ships to and its go.mod
// guards (review.App).
type AppConfig struct {
	Repo        string        `json:"repo"`
	Targets     []string      `json:"targets"`
	GoModGuards []GoModConfig `json:"goModGuards"`
	// Automatic, if set, makes the app ship its default branch: every build
	// of it goes to Automatic.Target by itself, and the other targets are
	// offered what is live there. nil: the app ships tags, each approved.
	Automatic *AutomaticConfig `json:"automatic"`
	// Checks are the app's own additions to the fixed checks.
	Checks ChecksConfig `json:"checks"`
}

// AutomaticConfig says which branch deploys where without an approval.
type AutomaticConfig struct {
	Branch string `json:"branch"`
	Target string `json:"target"`
}

// ChecksConfig is checks.CompilePatterns' input.
type ChecksConfig struct {
	Paths []string `json:"paths"`
	Words []string `json:"words"`
}

// GoModConfig is a review.GoModGuard.
type GoModConfig struct {
	Target   string `json:"target"`
	Contains string `json:"contains"`
	Reason   string `json:"reason"`
}

// TargetConfig is one server: the ssh host to reach its shiphub user at,
// and the known_hosts file holding its host key.
type TargetConfig struct {
	Host           string `json:"host"`
	KnownHostsFile string `json:"knownHostsFile"`
}

var (
	sshHostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
	ownerRe   = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)
)

// maxConfig bounds the configuration file.
const maxConfig = 1 << 20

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
	if err := decodeStrict(data, &c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if err := requireFields(data); err != nil {
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// requireFields refuses a configuration that leaves out a field: a
// forgotten setting must not silently take Go's zero value.
func requireFields(data []byte) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	for _, k := range []string{"listen", "origin", "rpId", "requireUserVerification", "stateDir", "apps", "targets",
		"ssh", "sshKeyFile", "githubTokenFiles", "enrolledKeysFile", "pollSeconds", "githubPollSeconds",
		"automaticPollSeconds", "reviewSocket", "reviewInputLimit", "reviewExpected", "allowLarge", "testGitHubBaseURL", "links"} {
		if _, ok := m[k]; !ok {
			return fmt.Errorf("config: %q is missing", k)
		}
	}
	return nil
}

func absClean(p string) bool { return filepath.IsAbs(p) && filepath.Clean(p) == p }

// Validate checks every value.
func (c *Config) Validate() error {
	bad := func(format string, a ...any) error { return fmt.Errorf("config: "+format, a...) }
	if err := validListen(c.Listen); err != nil {
		return err
	}
	ac := approve.Config{RPID: c.RPID, Origin: c.Origin, RequireUserVerification: c.RequireUserVerification}
	if err := ac.Validate(); err != nil {
		return bad("%v", err)
	}
	host := strings.TrimPrefix(c.Origin, "https://")
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host != c.RPID && !strings.HasSuffix(host, "."+c.RPID) {
		return bad("origin must be on rpId or a subdomain of it")
	}
	if !absClean(c.StateDir) || c.StateDir == "/" {
		return bad("stateDir must be an absolute, clean path")
	}
	if c.EnrolledKeysFile != "" && !absClean(c.EnrolledKeysFile) {
		return bad("enrolledKeysFile must be \"\" (no keys yet) or an absolute, clean path")
	}
	for _, p := range []string{c.SSH, c.SSHKeyFile} {
		if !absClean(p) {
			return bad("ssh and sshKeyFile must be absolute, clean paths")
		}
	}
	for _, n := range []int{c.PollSeconds, c.GitHubPollSeconds, c.AutomaticPollSeconds} {
		if n < 30 || n > 86400 {
			return bad("pollSeconds, githubPollSeconds and automaticPollSeconds must be 30 to 86400")
		}
	}
	if c.ReviewSocket != "" && !absClean(c.ReviewSocket) {
		return bad("reviewSocket must be \"\" (no AI reviewers) or an absolute, clean path")
	}
	if (c.ReviewSocket == "") != (c.ReviewInputLimit == 0) || c.ReviewInputLimit < 0 || c.ReviewInputLimit > client.HardInputLimit {
		return bad("reviewInputLimit must be 1 to %d with a reviewSocket, and 0 without one", client.HardInputLimit)
	}
	for i, n := range c.ReviewExpected {
		if !client.ValidName(n) || contains(c.ReviewExpected[:i], n) {
			return bad("reviewExpected: %q is not a reviewer's name, or is there twice", n)
		}
	}
	if len(c.Targets) == 0 {
		return bad("no targets")
	}
	for name, t := range c.Targets {
		if !approve.ValidTarget(name) {
			return bad("bad target name %q", name)
		}
		if !sshHostRe.MatchString(t.Host) {
			return bad("target %s: bad host", name)
		}
		if !absClean(t.KnownHostsFile) {
			return bad("target %s: knownHostsFile must be an absolute, clean path", name)
		}
	}
	if len(c.GitHubTokenFiles) == 0 {
		return bad("no githubTokenFiles")
	}
	for owner, p := range c.GitHubTokenFiles {
		if !ownerRe.MatchString(owner) || !absClean(p) {
			return bad("bad githubTokenFiles entry for %q", owner)
		}
	}
	if _, err := c.reviewConfig(); err != nil {
		return bad("%v", err)
	}
	for name, a := range c.Apps {
		owner, _, _ := strings.Cut(a.Repo, "/")
		if _, ok := c.GitHubTokenFiles[owner]; !ok {
			return bad("app %s: no GitHub token for %s", name, owner)
		}
		if _, err := ParseAppName(name); err != nil {
			return bad("bad app name %q", name)
		}
		for _, t := range a.Targets {
			if _, ok := c.Targets[t]; !ok {
				return bad("app %s: target %s is not in targets", name, t)
			}
		}
		if a.Automatic != nil {
			if a.Automatic.Branch == "" {
				return bad("app %s: automatic needs a branch", name)
			}
			if !contains(a.Targets, a.Automatic.Target) {
				return bad("app %s: automatic.target %s is not one of its targets", name, a.Automatic.Target)
			}
		}
		if _, err := checks.CompilePatterns(a.Checks.Paths, a.Checks.Words); err != nil {
			return bad("app %s: %v", name, err)
		}
	}
	if len(c.Links) > maxLinks {
		return bad("at most %d links", maxLinks)
	}
	for _, l := range c.Links {
		if _, err := safe.ParseLabel(l.Name); err != nil {
			return bad("link %q: bad name", l.Name)
		}
		if _, err := safe.ParseHost(l.Host); err != nil || len(l.Host) > 253 || !strings.Contains(l.Host, ".") {
			return bad("link %s: host must be a full host name", l.Name)
		}
		if l.Port < 0 || l.Port > 65535 {
			return bad("link %s: port must be 0 (443) to 65535", l.Name)
		}
	}
	if c.TestGitHubBaseURL != "" {
		u, err := url.Parse(c.TestGitHubBaseURL)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return bad("testGitHubBaseURL must be an https URL")
		}
	}
	return nil
}

func validListen(l string) error {
	if p, ok := strings.CutPrefix(l, "unix:"); ok {
		if !absClean(p) {
			return errors.New("config: listen unix: needs an absolute, clean path")
		}
		return nil
	}
	host, port, err := net.SplitHostPort(l)
	if err != nil || port == "" {
		return errors.New("config: listen must be a loopback host:port or unix:<path>")
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return errors.New("config: listen must be on a loopback address (Caddy is the only way in)")
	}
	return nil
}

// reviewConfig is the review.Config the apps describe.
func (c *Config) reviewConfig() (review.Config, error) {
	rc := review.Config{Apps: map[string]review.App{}}
	for name, a := range c.Apps {
		ra := review.App{Repo: a.Repo, Targets: append([]string(nil), a.Targets...)}
		for _, g := range a.GoModGuards {
			ra.GoModGuards = append(ra.GoModGuards, review.GoModGuard{Target: g.Target, Contains: g.Contains, Reason: g.Reason})
		}
		if a.Automatic != nil {
			ra.Branch = a.Automatic.Branch
		}
		rc.Apps[name] = ra
	}
	return rc, rc.Validate()
}

// AutomaticTargets is, for each automatic app, the one server it may be
// deployed to without an approval.
func (c *Config) AutomaticTargets() map[string]string {
	m := map[string]string{}
	for name, a := range c.Apps {
		if a.Automatic != nil {
			m[name] = a.Automatic.Target
		}
	}
	return m
}

// decodeStrict decodes exactly one JSON value into v: unknown fields and
// trailing data are errors.
func decodeStrict(data []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing data after the JSON value")
	}
	return nil
}

// ReadSecretFile reads a small file holding one secret word (a token),
// with at most one trailing newline. The value is never put in an error.
func ReadSecretFile(path string) (string, error) {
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
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return "", fmt.Errorf("%s does not hold one word", path)
	}
	return s, nil
}
