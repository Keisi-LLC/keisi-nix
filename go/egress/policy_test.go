package egress

import (
	"net/netip"
	"strings"
	"testing"
)

func TestParseTarget(t *testing.T) {
	good := []struct {
		in   string
		def  uint16
		want string
		ip   bool
	}{
		{"api.resend.com", 443, "api.resend.com:443", false},
		{"API.Resend.COM.", 443, "api.resend.com:443", false},
		{"api.resend.com:8443", 443, "api.resend.com:8443", false},
		{"keisi-citadel.s3.us-west-004.backblazeb2.com", 443, "keisi-citadel.s3.us-west-004.backblazeb2.com:443", false},
		{"localhost", 443, "localhost:443", false},
		{"1.2.3.4", 443, "1.2.3.4:443", true},
		{"1.2.3.4:80", 0, "1.2.3.4:80", true},
		{"[2001:db8::1]", 443, "[2001:db8::1]:443", true},
		{"[2001:DB8:0::1]:8443", 0, "[2001:db8::1]:8443", true},
		{"[::ffff:1.2.3.4]:443", 0, "", false}, // mapped addresses are refused in brackets
	}
	for _, c := range good {
		got, err := ParseTarget(c.in, c.def)
		if c.want == "" {
			if err == nil {
				t.Errorf("ParseTarget(%q) = %v, want an error", c.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseTarget(%q): %v", c.in, err)
			continue
		}
		if got.String() != c.want || got.IP.IsValid() != c.ip {
			t.Errorf("ParseTarget(%q) = %q (ip %v), want %q (ip %v)", c.in, got.String(), got.IP.IsValid(), c.want, c.ip)
		}
	}

	bad := []string{
		"", ":443", "host:", "host:0", "host:65536", "host:+443", "host:44 3", "host:0x1bb",
		"host:443:443", "2001:db8::1", "2001:db8::1:443", "[2001:db8::1", "[2001:db8::1]443",
		"[1.2.3.4]:443", "[fe80::1%eth0]:443", "-bad.com", "bad-.com", "a..b", "a.b..",
		"under_score.com", "sp ace.com", "uniçode.com", "127.1", "2130706433", "0x7f.1",
		"a." + strings.Repeat("b", 64) + ".com", strings.Repeat("a.", 127) + "com",
		"host/path", "user@host", "*.example.com",
	}
	for _, in := range bad {
		if got, err := ParseTarget(in, 443); err == nil {
			t.Errorf("ParseTarget(%q) = %q, want an error", in, got.String())
		}
	}
	if _, err := ParseTarget("example.com", 0); err == nil {
		t.Error("ParseTarget without a port and no default: want an error")
	}
}

func TestSpecial(t *testing.T) {
	special := []string{
		"0.0.0.0", "0.1.2.3", "10.1.2.3", "100.64.0.1", "100.127.255.255", "127.0.0.1",
		"127.0.10.5", "169.254.169.254", "172.16.0.1", "172.31.255.255", "192.168.1.2",
		"192.0.0.1", "192.0.2.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1",
		"240.0.0.1", "255.255.255.255",
		"::", "::1", "::127.0.0.1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "fe80::1",
		"fc00::1", "fd7a:115c:a1e0::1", "ff02::1", "2001:db8::1", "2002:7f00:1::1",
		"64:ff9b::7f00:1", "64:ff9b::a00:1", "64:ff9b:1::1", "fec0::1", "100::1", "2001::1",
	}
	for _, s := range special {
		if sp, why := Special(netip.MustParseAddr(s)); !sp || why == "" {
			t.Errorf("Special(%s) = %v %q, want special", s, sp, why)
		}
	}
	public := []string{
		"1.1.1.1", "8.8.8.8", "100.63.255.255", "100.128.0.0", "172.15.255.255", "172.32.0.0",
		"192.167.255.255", "192.169.0.0", "104.16.0.1", "::ffff:1.1.1.1", "2606:4700::1111",
		"2a00:1450::1", "64:ff9b::101:101",
	}
	for _, s := range public {
		if sp, why := Special(netip.MustParseAddr(s)); sp {
			t.Errorf("Special(%s) = special (%s), want public", s, why)
		}
	}
	if sp, _ := Special(netip.Addr{}); !sp {
		t.Error("the zero Addr must count as special")
	}
	if sp, _ := Special(netip.MustParseAddr("2a00:1450::1%eth0")); !sp {
		t.Error("a scoped address must count as special")
	}
}

func TestMayDial(t *testing.T) {
	_, apps, err := ParseConfig([]byte(`{
		"proxyPort": 3128, "maxConnsPerApp": 4, "handshakeTimeoutSeconds": 10,
		"dialTimeoutSeconds": 10, "idleTimeoutSeconds": 300,
		"apps": [
			{"name": "strict", "address": "127.0.10.1", "mode": "enforce", "allow": [], "privateNetworks": [], "forwards": []},
			{"name": "lan", "address": "127.0.10.2", "mode": "enforce", "allow": [], "privateNetworks": ["192.168.1.0/24", "fd00::/8"], "forwards": []}
		]}`))
	if err != nil {
		t.Fatal(err)
	}
	strict, lan := apps[0], apps[1]
	cases := []struct {
		app  *App
		addr string
		want bool
	}{
		{strict, "1.1.1.1", true},
		{strict, "192.168.1.2", false},
		{strict, "127.0.0.1", false},
		{lan, "192.168.1.2", true},
		{lan, "::ffff:192.168.1.2", true},
		{lan, "192.168.2.2", false},
		{lan, "127.0.0.1", false},
		{lan, "fd00::1", true},
		{lan, "1.1.1.1", true},
	}
	for _, c := range cases {
		if got, why := c.app.MayDial(netip.MustParseAddr(c.addr)); got != c.want {
			t.Errorf("%s.MayDial(%s) = %v (%s), want %v", c.app.Name, c.addr, got, why, c.want)
		}
	}
}

func TestAllowed(t *testing.T) {
	_, apps, err := ParseConfig([]byte(`{
		"proxyPort": 3128, "maxConnsPerApp": 4, "handshakeTimeoutSeconds": 10,
		"dialTimeoutSeconds": 10, "idleTimeoutSeconds": 300,
		"apps": [{"name": "a", "address": "127.0.10.1", "mode": "enforce",
			"allow": ["API.example.com", "mail.example.com:465", "1.2.3.4", "[2001:db8::1]:8443"],
			"privateNetworks": [], "forwards": []}]}`))
	if err != nil {
		t.Fatal(err)
	}
	a := apps[0]
	for _, c := range []struct {
		target string
		want   bool
	}{
		{"api.example.com:443", true},
		{"API.EXAMPLE.COM.:443", true},
		{"api.example.com:80", false},
		{"x.api.example.com:443", false},
		{"example.com:443", false},
		{"mail.example.com:465", true},
		{"mail.example.com:443", false},
		{"1.2.3.4:443", true},
		{"1.2.3.4:80", false},
		{"[::ffff:1.2.3.4]:443", false}, // brackets around a mapped address are refused by ParseTarget
		{"[2001:db8::1]:8443", true},
		{"[2001:db8:0:0::1]:8443", true},
	} {
		tg, err := ParseTarget(c.target, 0)
		if err != nil {
			if c.want {
				t.Errorf("ParseTarget(%q): %v", c.target, err)
			}
			continue
		}
		if got := a.Allowed(tg); got != c.want {
			t.Errorf("Allowed(%s) = %v, want %v", c.target, got, c.want)
		}
	}
}

func TestParseConfigRefuses(t *testing.T) {
	base := func(apps string) string {
		return `{"proxyPort": 3128, "maxConnsPerApp": 4, "handshakeTimeoutSeconds": 10,
			"dialTimeoutSeconds": 10, "idleTimeoutSeconds": 300, "apps": [` + apps + `]}`
	}
	app := func(name, addr, mode, allow, private, forwards string) string {
		return `{"name": "` + name + `", "address": "` + addr + `", "mode": "` + mode + `", "allow": [` + allow +
			`], "privateNetworks": [` + private + `], "forwards": [` + forwards + `]}`
	}
	ok := app("a", "127.0.10.1", "enforce", `"x.com"`, ``, `{"port": 1025, "target": "127.0.0.1:1025"}`)
	if _, _, err := ParseConfig([]byte(base(ok))); err != nil {
		t.Fatalf("the good config: %v", err)
	}
	bad := map[string]string{
		"unknown field":     `{"proxyPort": 3128, "maxConnsPerApp": 4, "handshakeTimeoutSeconds": 10, "dialTimeoutSeconds": 10, "idleTimeoutSeconds": 300, "apps": [], "extra": 1}`,
		"no apps":           base(``),
		"trailing data":     base(ok) + `{}`,
		"bad name":          base(app("A_b", "127.0.10.1", "log", ``, ``, ``)),
		"duplicate name":    base(ok + "," + app("a", "127.0.10.2", "log", ``, ``, ``)),
		"duplicate address": base(ok + "," + app("b", "127.0.10.1", "log", ``, ``, ``)),
		"IPv6 address":      base(app("a", "::1", "log", ``, ``, ``)),
		"bad mode":          base(app("a", "127.0.10.1", "audit", ``, ``, ``)),
		"bad allow":         base(app("a", "127.0.10.1", "log", `"*.x.com"`, ``, ``)),
		"bad network":       base(app("a", "127.0.10.1", "log", ``, `"192.168.1.1/24"`, ``)),
		"forward on proxy":  base(app("a", "127.0.10.1", "log", ``, ``, `{"port": 3128, "target": "127.0.0.1:1"}`)),
		"forward to a name": base(app("a", "127.0.10.1", "log", ``, ``, `{"port": 1025, "target": "localhost:1025"}`)),
		"forward twice":     base(app("a", "127.0.10.1", "log", ``, ``, `{"port": 1025, "target": "127.0.0.1:1"}, {"port": 1025, "target": "127.0.0.1:2"}`)),
		"forward to port 0": base(app("a", "127.0.10.1", "log", ``, ``, `{"port": 1025, "target": "127.0.0.1:0"}`)),
		"zero timeout":      `{"proxyPort": 3128, "maxConnsPerApp": 4, "handshakeTimeoutSeconds": 0, "dialTimeoutSeconds": 10, "idleTimeoutSeconds": 300, "apps": [` + ok + `]}`,
		"zero conns":        `{"proxyPort": 3128, "maxConnsPerApp": 0, "handshakeTimeoutSeconds": 10, "dialTimeoutSeconds": 10, "idleTimeoutSeconds": 300, "apps": [` + ok + `]}`,
		"proxy port 0":      `{"proxyPort": 0, "maxConnsPerApp": 4, "handshakeTimeoutSeconds": 10, "dialTimeoutSeconds": 10, "idleTimeoutSeconds": 300, "apps": [` + ok + `]}`,
	}
	for what, cfg := range bad {
		if _, _, err := ParseConfig([]byte(cfg)); err == nil {
			t.Errorf("%s: accepted", what)
		}
	}
}
