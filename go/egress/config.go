package egress

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
)

// Config is keisi-egress's configuration: one JSON file rendered by
// modules/egress.nix, read strictly. An unknown field or a bad value is an
// error and the proxy does not start (and an app in enforce mode then
// reaches nothing, which is the safe way to fail).
type Config struct {
	// ProxyPort is the CONNECT proxy's port on every app's address.
	ProxyPort int `json:"proxyPort"`
	// MaxConnsPerApp bounds the connections one app has open through the
	// proxy and its forwards together; past it new ones are closed at once.
	MaxConnsPerApp int `json:"maxConnsPerApp"`
	// HandshakeTimeoutSeconds bounds reading the CONNECT request and,
	// after it, the ClientHello; also the name lookup.
	HandshakeTimeoutSeconds int `json:"handshakeTimeoutSeconds"`
	// DialTimeoutSeconds bounds connecting to the upstream.
	DialTimeoutSeconds int `json:"dialTimeoutSeconds"`
	// IdleTimeoutSeconds closes a tunnel when neither side has sent
	// anything for this long.
	IdleTimeoutSeconds int `json:"idleTimeoutSeconds"`

	Apps []AppConfig `json:"apps"`
}

// AppConfig is one app (services.keisi.egress.apps.<name>).
type AppConfig struct {
	Name string `json:"name"`
	// Address is the app's own loopback address, which identifies it.
	Address string `json:"address"`
	// Mode is "enforce" (refuse what the policy does not allow) or "log"
	// (allow it, and log it as "would-refuse").
	Mode string `json:"mode"`
	// Allow lists "host[:port]" entries (port 443 when left out). A name
	// matches only itself: no wildcards, no subdomains.
	Allow []string `json:"allow"`
	// PrivateNetworks lists CIDRs that a CONNECT may reach although they
	// are not public addresses (Special). Empty in production.
	PrivateNetworks []string `json:"privateNetworks"`
	// Forwards are plain TCP forwards from the app's address to fixed
	// local services.
	Forwards []ForwardConfig `json:"forwards"`
}

// ForwardConfig forwards <app address>:Port to Target (an IP literal and
// a port: no names, so no lookup).
type ForwardConfig struct {
	Port   int    `json:"port"`
	Target string `json:"target"`
}

// App is a checked AppConfig.
type App struct {
	Name     string
	Addr     netip.Addr
	Enforce  bool
	allow    map[string]bool // Target.String() of each entry
	private  []netip.Prefix
	forwards []forward

	sem      chan struct{} // MaxConnsPerApp slots
	refusals limiter       // refused and failed lines (limit.go)
	fwdLines limiter       // allowed forward lines (limit.go)
}

type forward struct {
	port   uint16
	target netip.AddrPort
}

// Mode is "enforce" or "log".
func (a *App) Mode() string {
	if a.Enforce {
		return "enforce"
	}
	return "log"
}

// Allowed reports whether t is in the app's allowlist.
func (a *App) Allowed(t Target) bool { return a.allow[t.String()] }

// MayDial reports whether the proxy may connect to addr for this app: a
// public address, or one inside its privateNetworks. When not, it says
// what kind of address it is.
func (a *App) MayDial(addr netip.Addr) (bool, string) {
	sp, why := Special(addr)
	if !sp {
		return true, ""
	}
	u := addr.Unmap()
	for _, p := range a.private {
		if p.Contains(u) {
			return true, ""
		}
	}
	return false, why
}

const maxConfig = 1 << 20

var appName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

// LoadConfig reads and checks the configuration file.
func LoadConfig(path string) (*Config, []*App, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, fmt.Errorf("config: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfig+1))
	if err != nil {
		return nil, nil, fmt.Errorf("config: %w", err)
	}
	if len(data) > maxConfig {
		return nil, nil, errors.New("config: larger than 1 MiB")
	}
	return ParseConfig(data)
}

// ParseConfig parses and checks a configuration, and returns its apps.
func ParseConfig(data []byte) (*Config, []*App, error) {
	var c Config
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return nil, nil, fmt.Errorf("config: %w", err)
	}
	if d.More() {
		return nil, nil, errors.New("config: trailing data")
	}
	apps, err := c.Check()
	if err != nil {
		return nil, nil, fmt.Errorf("config: %w", err)
	}
	return &c, apps, nil
}

// Check validates the configuration and compiles its apps.
func (c *Config) Check() ([]*App, error) {
	if c.ProxyPort < 1 || c.ProxyPort > 65535 {
		return nil, fmt.Errorf("proxyPort %d", c.ProxyPort)
	}
	if c.MaxConnsPerApp < 1 {
		return nil, errors.New("maxConnsPerApp must be at least 1")
	}
	if c.HandshakeTimeoutSeconds < 1 || c.DialTimeoutSeconds < 1 || c.IdleTimeoutSeconds < 1 {
		return nil, errors.New("every timeout must be at least 1 second")
	}
	if len(c.Apps) == 0 {
		return nil, errors.New("no apps")
	}
	names := map[string]bool{}
	addrs := map[netip.Addr]string{}
	var apps []*App
	for _, ac := range c.Apps {
		if !appName.MatchString(ac.Name) {
			return nil, fmt.Errorf("app name %q: lowercase letters, digits and '-', at most 40", ac.Name)
		}
		if names[ac.Name] {
			return nil, fmt.Errorf("app %s listed twice", ac.Name)
		}
		names[ac.Name] = true
		a := &App{Name: ac.Name, allow: map[string]bool{},
			refusals: newLimiter(refusalBurst, refusalRate),
			fwdLines: newLimiter(forwardBurst, forwardRate)}
		addr, err := netip.ParseAddr(ac.Address)
		if err != nil || !addr.Is4() || addr.IsUnspecified() {
			return nil, fmt.Errorf("app %s: address %q is not an IPv4 address", ac.Name, ac.Address)
		}
		if other, dup := addrs[addr]; dup {
			return nil, fmt.Errorf("apps %s and %s have the same address %s", other, ac.Name, addr)
		}
		addrs[addr] = ac.Name
		a.Addr = addr
		switch ac.Mode {
		case "enforce":
			a.Enforce = true
		case "log":
		default:
			return nil, fmt.Errorf("app %s: mode %q (enforce or log)", ac.Name, ac.Mode)
		}
		for _, s := range ac.Allow {
			t, err := ParseTarget(s, 443)
			if err != nil {
				return nil, fmt.Errorf("app %s: allow: %w", ac.Name, err)
			}
			a.allow[t.String()] = true
		}
		for _, s := range ac.PrivateNetworks {
			p, err := netip.ParsePrefix(s)
			if err != nil || p != p.Masked() {
				return nil, fmt.Errorf("app %s: privateNetworks: %q is not a network (address/length, host bits zero)", ac.Name, s)
			}
			a.private = append(a.private, p)
		}
		ports := map[int]bool{c.ProxyPort: true}
		for _, f := range ac.Forwards {
			if f.Port < 1 || f.Port > 65535 || ports[f.Port] {
				return nil, fmt.Errorf("app %s: forward port %d is invalid or used twice (or is the proxy's)", ac.Name, f.Port)
			}
			ports[f.Port] = true
			t, err := netip.ParseAddrPort(f.Target)
			if err != nil || t.Port() == 0 || t.Addr().Zone() != "" {
				return nil, fmt.Errorf("app %s: forward %d: target %q is not ip:port", ac.Name, f.Port, f.Target)
			}
			a.forwards = append(a.forwards, forward{port: uint16(f.Port), target: t})
		}
		a.sem = make(chan struct{}, c.MaxConnsPerApp)
		apps = append(apps, a)
	}
	return apps, nil
}
