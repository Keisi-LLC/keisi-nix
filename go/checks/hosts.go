package checks

import (
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

// Hosts outside the app that added lines name and removed lines do not.

// builtHost stands for an address put together while the program runs.
const builtHost = "(an address put together while the app runs)"

var (
	// A scheme, or nothing for "//host" in a quote, =, ( or url(; then
	// everything up to what ends an authority. Browsers take \ for /.
	urlRE  = regexp.MustCompile(`(?i)\b(https?|wss?|ftps?|sftp|ssh|git|smtps?|imaps?|ldaps?|tcp|udp|redis|rediss|postgres|postgresql|mysql|mongodb(?:\+srv)?|amqps?|s3|data|javascript):(?:[\\/]\s*)*[\\/]((?:<[\w -]{1,30}>\.|[^\s"'\x60<>)\\/#])*)`)
	bareRE = regexp.MustCompile(`(?i)["'\x60=(]\s*[\\/]{2}([^\s"'\x60<>)\\/#]+)`)
	// A whole quoted string that is a host, with or without a port and path.
	quotedRE = regexp.MustCompile(`(?i)["'\x60]((?:[a-z0-9_](?:[a-z0-9_-]{0,62})\.)+[a-z][a-z0-9-]{1,30}|[0-9]{1,3}(?:\.[0-9]{1,3}){3}|\[[0-9a-f:.]+\])(:[0-9]{1,5})?(/[^"'\x60\s]*)?["'\x60]`)
	// SVG and XHTML name their language with an address nothing fetches.
	namespaceRE = regexp.MustCompile(`(?i)\bhttp://www\.w3\.org/(?:2000/svg|1999/xhtml|1999/xlink|2000/xmlns/?|1998/Math/MathML|XML/1998/namespace|1999/02/22-rdf-syntax-ns#?)`)
	importRE    = regexp.MustCompile(`^\s*(?:import\s+)?(?:[\w.]+\s+)?["\x60][^"\x60:]+["\x60]\s*(?://.*)?$`)
	labelRE     = regexp.MustCompile(`^[a-z0-9_](?:[a-z0-9_-]{0,62})$`)
)

// endings a bare quoted name must have to be taken for a host when it has no
// port: the common ones, and not those that are file types or field names.
var endings = map[string]bool{}

func init() {
	for _, w := range strings.Fields(`com net org edu gov mil int io ai app dev co us uk eu de fr nl se no fi dk ch at be es it pt pl cz ie ca au nz
		br mx ar cl jp cn kr tw hk sg in ru ua by tr il za info biz xyz top site online store shop tech cloud club live life fun
		space website page link click icu buzz cyou rest monster me tv ws gg fm ly to cc la su pw tk ml ga cf gq lol
		email host systems network digital media agency studio solutions services run st onion workers pages internal`) {
		endings[w] = true
	}
}

// hostsIn adds every host text names to set. t is plain text; only: count
// this match. prose: a document. imports: a quoted path alone on its line is
// an import.
func hostsIn(t marked, prose, imports bool, set map[string]bool, only func(from, to int) bool) {
	t = t.rewrite(namespaceRE, func(string) (string, bool) { return "", true })
	for _, m := range urlRE.FindAllSubmatchIndex(t.b, -1) {
		if !only(m[0], m[1]) {
			continue
		}
		switch strings.ToLower(string(t.b[m[2]:m[3]])) {
		case "data", "javascript":
			continue // not addresses
		}
		if h := hostOf(string(t.b[m[4]:m[5]])); h != "" {
			set[h] = true
		}
	}
	for _, m := range bareRE.FindAllSubmatchIndex(t.b, -1) {
		if only(m[0], m[1]) {
			// Without a scheme, only what can be a host: "//" starts comments
			// and ends patterns too.
			h := hostOf(string(t.b[m[2]:m[3]]))
			if strings.Contains(h, ".") && h[0] != '(' || strings.Contains(h, "??") {
				set[h] = true
			}
		}
	}
	if prose {
		return // a quoted name in a text is a file or a word
	}
	for _, m := range quotedRE.FindAllSubmatchIndex(t.b, -1) {
		if !only(m[0], m[1]) {
			continue
		}
		h, port := strings.ToLower(string(t.b[m[2]:m[3]])), m[4] >= 0
		if h[0] != '[' && !isIP(h) {
			last := h[strings.LastIndexByte(h, '.')+1:]
			if !port && !endings[last] {
				continue
			}
		}
		if imports && !port && importRE.Match(lineAt(t.b, m[0])) {
			continue
		}
		if h = hostOf(h); h != "" {
			set[h] = true
		}
	}
}

// lineAt is the line around b[i], cut to 500 bytes each way (so cut, it is no
// import): a file that is one long line must not be read again per match.
func lineAt(b []byte, i int) []byte {
	from, to := i, i
	for from > 0 && b[from-1] != '\n' && i-from < 500 {
		from--
	}
	for to < len(b) && b[to] != '\n' && to-i < 500 {
		to++
	}
	return b[from:to]
}

func isIP(s string) bool {
	_, err := netip.ParseAddr(strings.Trim(s, "[]"))
	return err == nil
}

// hostOf is the host of a URL's authority, in lower case: what follows the
// last "@" (what comes before only looks like a host), without the port.
// "" for the app's own machine. What can't be read as a host is said to be
// so, never dropped.
func hostOf(a string) string {
	a = strings.ToLower(a)
	if i := strings.LastIndexByte(a, '@'); i >= 0 {
		a = a[i+1:]
	}
	// A byte outside ASCII shows as '?' here, and every such letter has at
	// least two; one alone starts the query.
	if i := strings.IndexByte(a, '?'); i >= 0 && !strings.Contains(a, "??") {
		a = a[:i]
	}
	if i := strings.IndexByte(a, '&'); i >= 0 {
		a = a[:i]
	}
	cut := strings.TrimRight(a, ".,;:!|")
	if cut == "" || strings.HasSuffix(a, ".") && !strings.Contains(cut, ".") {
		return builtHost // "https://" or "https://s3.", and the rest from elsewhere
	}
	a = cut
	if strings.Trim(a, "?") == "" {
		return "(an address that can't be read)"
	}
	if a[0] == '[' {
		i := strings.IndexByte(a, ']')
		if i < 0 {
			return "(an address that can't be read: " + a + ")"
		}
		a = a[1:i]
	} else if h, port, ok := strings.Cut(a, ":"); ok && strings.Trim(port, "0123456789") == "" {
		a = h
	}
	if ip, err := netip.ParseAddr(a); err == nil {
		if ip.IsLoopback() || ip.IsUnspecified() {
			return ""
		}
		return ip.String()
	}
	if a == "localhost" || strings.HasSuffix(a, ".localhost") {
		return ""
	}
	// %s, {host}, $HOST, {{.Host}}, <host>: filled in later. Say what is fixed.
	if strings.ContainsAny(a, "%{}$+*<>") {
		fixed := ""
		for i := len(a) - 1; i >= 0 && !strings.ContainsRune("%{}$+*<>", rune(a[i])); i-- {
			fixed = a[i:]
		}
		if i := strings.IndexByte(fixed, '.'); i >= 0 && strings.Contains(fixed[i+1:], ".") {
			return "*" + fixed[i:]
		}
		return builtHost
	}
	for _, l := range strings.Split(strings.TrimSuffix(a, "."), ".") {
		if !labelRE.MatchString(l) {
			return "(an address that can't be read: " + a + ")"
		}
	}
	return a
}

func hosts(c *change) *Flag {
	type where struct{ files []string }
	fresh, old := map[string]*where{}, map[string]bool{}
	docs, oldDocs := map[string]*where{}, map[string]bool{}
	for _, f := range c.files {
		// go.mod's paths are modules: the dependency check names them.
		if f.isTest() || f.any(isSums) || f.any(func(p string) bool { return base(p) == "go.mod" }) {
			continue
		}
		prose := f.any(isProse) && !f.any(isCodeName) || strings.Contains("/"+f.name(), "/testdata/") || isOtherTest(f.name())
		imports := ext(f.name()) == ".go" || ext(f.name()) == ".templ"
		set, was := map[string]bool{}, map[string]bool{}
		t := f.plain()
		hostsIn(t, prose, imports, set, t.fresh)
		var r marked
		r.add(strings.Join(f.removed, "\n"), true)
		hostsIn(r.plain(), prose, imports, was, func(int, int) bool { return true })
		to, gone := fresh, old
		if prose {
			to, gone = docs, oldDocs
		}
		for h := range set {
			if to[h] == nil {
				to[h] = &where{}
			}
			to[h].files = append(to[h].files, f.name())
		}
		for h := range was {
			gone[h] = true
		}
	}
	collect := func(m map[string]*where, gone map[string]bool) (names, files []string) {
		for h := range m {
			if !gone[h] {
				names = append(names, h)
			}
		}
		names = sorted(names)
		// What has a name comes first.
		sort.SliceStable(names, func(i, j int) bool { return names[i][0] != '(' && names[j][0] == '(' })
		for _, h := range names {
			files = append(files, m[h].files...)
		}
		return names, files
	}
	names, files := collect(fresh, old)
	for h := range fresh {
		oldDocs[h] = true // named once is enough
	}
	docNames, docFiles := collect(docs, oldDocs)
	inDocs := about("Only in documents or tests:", docNames)
	if len(names) == 0 {
		if len(docNames) == 0 {
			return nil
		}
		return flag(IDHosts, Notice, "New web addresses in documents or tests", docFiles, inDocs)
	}
	return flag(IDHosts, Look, "New web addresses in the code", append(files, docFiles...),
		"The app may now send to, load from or link to: "+listN(names, 15)+".", inDocs)
}
