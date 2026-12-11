// Package egress is keisi-egress: the one way out to the network for the
// keisi apps that opt in (services.keisi.egress, modules/egress.nix).
//
// Each such app gets a loopback address of its own (127.0.10.<n>). In
// enforce mode the kernel lets the app's cgroup talk to that address and to
// nothing else (systemd IPAddressDeny=any, IPAddressAllow=<it>/32), so
// everything the app sends off the box goes through this proxy, which
// knows which app it is talking to from the local address the connection
// arrived on. What it offers on that address:
//
//   - an HTTP CONNECT proxy (HTTPS_PROXY): only CONNECT, only to the
//     host:port pairs in that app's allowlist, only to public addresses
//     (unless the app's privateNetworks say otherwise), and only for a TLS
//     connection whose ClientHello names the host the app asked for;
//   - plain TCP forwards to fixed local services (Mailpit's SMTP).
//
// In log mode the same checks run but nothing is refused: what would have
// been is logged as "would-refuse", so an allowlist can be learned from a
// week of real traffic before it is enforced.
//
// Every connection, allowed or not, is one line in the journal.
package egress

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// Target is where a CONNECT asks to go, or an allowlist entry: a host name
// (lowercase, without a trailing dot) or an IP literal, and a port.
type Target struct {
	Host string     // the name, or the IP literal in its canonical form
	IP   netip.Addr // valid only when Host is an IP literal
	Port uint16
}

// String is host:port, with brackets around an IPv6 literal. It is the key
// allowlists are matched on, so two spellings of one target give one string.
func (t Target) String() string {
	return net.JoinHostPort(t.Host, strconv.Itoa(int(t.Port)))
}

// ParseTarget parses "host", "host:port", "a.b.c.d[:port]" or
// "[v6][:port]". A missing port is defaultPort; when defaultPort is 0 the
// port is required (a CONNECT request always carries one).
//
// Names are lowercased and lose one trailing dot, then must be plain DNS
// host names: labels of letters, digits and '-', not starting or ending
// with '-', at most 63 characters each and 253 in all. A name whose last
// label is all digits is refused: no top-level domain is numeric, and
// some resolvers read "127.1" or "2130706433" as an address.
func ParseTarget(s string, defaultPort uint16) (Target, error) {
	host, portStr, hasPort := s, "", false
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end < 0 {
			return Target{}, fmt.Errorf("%q: '[' without ']'", s)
		}
		host = s[1:end]
		switch rest := s[end+1:]; {
		case rest == "":
		case strings.HasPrefix(rest, ":"):
			portStr, hasPort = rest[1:], true
		default:
			return Target{}, fmt.Errorf("%q: unexpected %q after ']'", s, rest)
		}
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.Is6() || ip.Is4In6() || ip.Zone() != "" {
			return Target{}, fmt.Errorf("%q: not an IPv6 address in brackets", s)
		}
	} else if i := strings.LastIndexByte(s, ':'); i >= 0 {
		if strings.Count(s, ":") > 1 {
			return Target{}, fmt.Errorf("%q: an IPv6 address must be in brackets", s)
		}
		host, portStr, hasPort = s[:i], s[i+1:], true
	}

	port := defaultPort
	if hasPort {
		p, err := parsePort(portStr)
		if err != nil {
			return Target{}, fmt.Errorf("%q: %w", s, err)
		}
		port = p
	} else if port == 0 {
		return Target{}, fmt.Errorf("%q: no port", s)
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return Target{}, fmt.Errorf("%q: an address with a zone", s)
		}
		ip = ip.Unmap()
		return Target{Host: ip.String(), IP: ip, Port: port}, nil
	}
	name, err := normalizeName(host)
	if err != nil {
		return Target{}, fmt.Errorf("%q: %w", s, err)
	}
	return Target{Host: name, Port: port}, nil
}

// parsePort accepts 1 to 65535 in plain decimal (no sign, no leading
// zeros beyond the number itself, at most five digits).
func parsePort(s string) (uint16, error) {
	if s == "" || len(s) > 5 {
		return 0, fmt.Errorf("bad port %q", s)
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("bad port %q", s)
		}
	}
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("bad port %q", s)
	}
	return uint16(n), nil
}

// normalizeName lowercases a host name, drops one trailing dot and checks
// it (see ParseTarget).
func normalizeName(h string) (string, error) {
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if h == "" {
		return "", errors.New("empty host name")
	}
	if len(h) > 253 {
		return "", errors.New("host name longer than 253 characters")
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 {
			return "", fmt.Errorf("bad host name %q: empty label or one longer than 63", h)
		}
		if l[0] == '-' || l[len(l)-1] == '-' {
			return "", fmt.Errorf("bad host name %q: a label starts or ends with '-'", h)
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", fmt.Errorf("bad host name %q: only letters, digits, '-' and '.'", h)
			}
		}
	}
	last := labels[len(labels)-1]
	if strings.Trim(last, "0123456789") == "" {
		return "", fmt.Errorf("bad host name %q: the last label is a number", h)
	}
	return h, nil
}

// specialRanges are the addresses that are not "somewhere on the public
// internet": this box, its networks, the tailnet, and ranges that are not
// routed at all. A name in an allowlist that resolves into one of them is
// refused unless the app's privateNetworks include the address: otherwise
// a public name pointed at 127.0.0.1 (or a rebinding DNS answer) would
// open every service on the box, its LAN and its tailnet to the app.
var specialRanges = func() []struct {
	p   netip.Prefix
	why string
} {
	list := []struct{ cidr, why string }{
		{"0.0.0.0/8", "this-network"},
		{"10.0.0.0/8", "private"},
		{"100.64.0.0/10", "shared address space (CGNAT, Tailscale)"},
		{"127.0.0.0/8", "loopback"},
		{"169.254.0.0/16", "link-local"},
		{"172.16.0.0/12", "private"},
		{"192.0.0.0/24", "IETF protocol assignments"},
		{"192.0.2.0/24", "documentation"},
		{"192.88.99.0/24", "6to4 relay anycast"},
		{"192.168.0.0/16", "private"},
		{"198.18.0.0/15", "benchmarking"},
		{"198.51.100.0/24", "documentation"},
		{"203.0.113.0/24", "documentation"},
		{"224.0.0.0/4", "multicast"},
		{"240.0.0.0/4", "reserved"}, // includes 255.255.255.255
		{"::/96", "unspecified, loopback or IPv4-compatible"},
		{"64:ff9b:1::/48", "local-use NAT64"},
		{"100::/64", "discard-only"},
		{"2001::/23", "IETF protocol assignments (Teredo and others)"},
		{"2001:db8::/32", "documentation"},
		{"2002::/16", "6to4"},
		{"3fff::/20", "documentation"},
		{"5f00::/16", "SRv6"},
		{"fc00::/7", "unique local (private)"},
		{"fe80::/10", "link-local"},
		{"fec0::/10", "site-local"},
		{"ff00::/8", "multicast"},
	}
	out := make([]struct {
		p   netip.Prefix
		why string
	}, len(list))
	for i, r := range list {
		out[i].p = netip.MustParsePrefix(r.cidr)
		out[i].why = r.why
	}
	return out
}()

var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// Special reports whether addr is not a public internet address, and what
// it is. An IPv4-mapped IPv6 address is judged as the IPv4 address, and a
// well-known-prefix NAT64 address as the IPv4 address it embeds.
func Special(addr netip.Addr) (bool, string) {
	if !addr.IsValid() {
		return true, "invalid"
	}
	if addr.Zone() != "" {
		return true, "scoped (has a zone)"
	}
	addr = addr.Unmap()
	if nat64.Contains(addr) {
		b := addr.As16()
		v4 := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
		if sp, why := Special(v4); sp {
			return true, "NAT64 of " + why
		}
		return false, ""
	}
	for _, r := range specialRanges {
		if r.p.Contains(addr) {
			return true, r.why
		}
	}
	return false, ""
}
