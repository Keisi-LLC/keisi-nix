package safe

import (
	"strings"
	"testing"
)

// Every value that reaches a page with a script passes one of these; none
// may let through a character that means something in HTML, a script, a URL
// or an attribute.
func TestParsers(t *testing.T) {
	sha := strings.Repeat("a", 40)
	cases := map[string]struct {
		parse func(string) (string, error)
		good  []string
		bad   []string
	}{
		"app":    {func(s string) (string, error) { v, e := ParseApp(s); return v.String(), e }, []string{"demo", "waitlist-2"}, []string{"", "Demo", "9demo", "de mo", "demo<", "a/b", "demo\n"}},
		"target": {func(s string) (string, error) { v, e := ParseTarget(s); return v.String(), e }, []string{"box", "lcbuild"}, []string{"", "-box", "box;id", "box\"", "BOX"}},
		"tag":    {func(s string) (string, error) { v, e := ParseTag(s); return v.String(), e }, []string{"v2026.12.10", "v2026.12.10.2"}, []string{"", "2026.12.10", "v2026.12.10;", "v2026.12.10<", "v2026.13.40x"}},
		"commit": {func(s string) (string, error) { v, e := ParseCommit(s); return v.String(), e }, []string{sha}, []string{"", sha[:39], strings.ToUpper(sha), sha + "a", strings.Repeat("g", 40)}},
		"hash":   {func(s string) (string, error) { v, e := ParseHash(s); return v.String(), e }, []string{strings.Repeat("0", 64)}, []string{"", strings.Repeat("0", 63), strings.Repeat("Z", 64)}},
		"id":     {func(s string) (string, error) { v, e := ParseID(s); return v.String(), e }, []string{strings.Repeat("a", 32)}, []string{"", "../" + strings.Repeat("a", 29), strings.Repeat("A", 32)}},
		"nonce":  {func(s string) (string, error) { v, e := ParseNonce(s); return v.String(), e }, []string{strings.Repeat("0", 32)}, []string{"", strings.Repeat("0", 31), strings.Repeat("F", 32), strings.Repeat("0", 32) + "\n"}},
		"token":  {func(s string) (string, error) { v, e := ParseToken(s); return v.String(), e }, []string{strings.Repeat("f", 64)}, []string{"", strings.Repeat("f", 65), "\"" + strings.Repeat("f", 63)}},
		"key":    {func(s string) (string, error) { v, e := ParseKeyName(s); return v.String(), e }, []string{"yubikey-a"}, []string{"", "Key A", "k\"", "k<"}},
		"label":  {func(s string) (string, error) { v, e := ParseLabel(s); return v.String(), e }, []string{"AppShelf", "a.b_c-1"}, []string{"", "App Shelf", "-x", "a<b", "a\"b", "a&b", "a/b", "abcdefghijklmnopqrstuvwxyz0123456"}},
		"b64":    {func(s string) (string, error) { v, e := ParseB64(s); return v.String(), e }, []string{"AAAA", "a-_Z"}, []string{"", "AA==", "a+b/", "a b", "a\"", strings.Repeat("A", 4097)}},
		"host":   {func(s string) (string, error) { v, e := ParseHost(s); return v.String(), e }, []string{"keisi-hub.tail1234.ts.net"}, []string{"", "Hub.ts.net", "hub..ts.net", "-hub.ts.net", "hub.ts.net/", "hub ts"}},
	}
	for name, c := range cases {
		for _, g := range c.good {
			if v, err := c.parse(g); err != nil || v != g {
				t.Errorf("%s %q: %q %v", name, g, v, err)
			}
		}
		for _, b := range c.bad {
			if v, err := c.parse(b); err == nil || v != "" {
				t.Errorf("%s %q accepted (%q)", name, b, v)
			}
		}
	}
}
