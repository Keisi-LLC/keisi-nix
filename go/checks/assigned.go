package checks

import (
	"regexp"
	"slices"
	"strings"
)

// What is given to a setting whose name says that it holds a password, key
// or token. A password need not look random ("ThistleOrchidLantern", "violet
// orange apple"), so here it is the other way round: the value counts unless
// it is clearly something else (notSecret): a label, a name, a placeholder.

// fileKind is what a value without quotes is in a file.
type fileKind int

const (
	codeFile     fileKind = iota // an expression
	settingsFile                 // the value itself: YAML, env files, scripts, and what documents them
	sumsFile                     // a list of checksums: only the sure forms count
)

func kindOf(paths ...string) fileKind {
	kind := codeFile
	for _, p := range paths {
		if isSums(p) {
			return sumsFile
		}
		if settingsRE.MatchString(base(p)) {
			kind = settingsFile
		}
	}
	return kind
}

var settingsRE = regexp.MustCompile(`\.(?:ya?ml|env|ini|conf|cfg|cnf|toml|properties|service|timer|socket|sh|bash|zsh|fish|tf|hcl|md|markdown|txt|rst|adoc|xcconfig|example|sample|template|dist)$|^(?:dockerfile|containerfile|makefile|caddyfile|procfile|\.env.*)(?:\..*)?$`)

const maxValue = 4096 // a longer value is not looked at to its end

// eachAssigned calls f with where each value is that a secret setting is
// given, until f returns false. clean: as in eachSecret. Text that is made to
// take long counts as holding one.
func eachAssigned(text string, kind fileKind, f func(from, to int, clean bool) bool) {
	done := 0
	p := assigned{text: text, kind: kind, work: 4*len(text) + 1<<18, found: f}
	for _, m := range secretWordRE.FindAllStringIndex(text, -1) {
		if m[0] < done {
			continue
		}
		p.from, p.to = m[0], m[1]
		for p.from > done && nameByte(text[p.from-1]) {
			p.from--
		}
		for p.to < len(text) && nameByte(text[p.to]) {
			p.to++
		}
		done = p.to
		for p.to > m[1] && (text[p.to-1] == '.' || text[p.to-1] == '-') {
			p.to--
		}
		p.name = strings.TrimLeft(text[p.from:p.to], "-.")
		p.in = p.quote(p.from)
		if holdsSecretByName(p.name) && !p.values() {
			return
		}
		if p.work < 0 {
			f(p.from, p.to, false)
			return
		}
	}
}

func nameByte(c byte) bool { return alnum(c) || c == '_' || c == '-' || c == '.' }

func alnum(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' || c >= '0' && c <= '9' }

func set(words string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(words) {
		m[w] = true
	}
	return m
}

// ---- names ---------------------------------------------------------------------

var (
	// Where to look; holdsSecretByName decides.
	secretWordRE = regexp.MustCompile(`(?i)secret|token|passw(?:or)?d|pwd|passphrase|passcode|pass|pw|psk|pepper|credential|(?:api|private|access|signing|encryption|master|auth|hmac|session|jwt|csrf|license)[_-]?key`)
	inWordRE     = regexp.MustCompile(`secret|token|passw(?:or)?d|pwd|passphrase|passcode|pepper|credential|(?:api|private|access|signing|encryption|master|auth|hmac|session|jwt|csrf|license)key`)
	// "dbpass" and "adminpw", but not "bypass".
	shortWordRE = regexp.MustCompile(`(?:pass|pw|psk)$`)
	notShort    = set("bypass compass encompass trespass surpass overpass underpass")
	keyOf       = set("api private access signing encryption master auth hmac secret session jwt csrf license")

	// After the secret word: the setting is about the secret, and not it.
	aboutAfter = set(`label labels text title titles name names field fields url urls uri path paths file files dir min max length len size policy rule rules
		error errors err msg message messages placeholder hint help input id ids type types kind class css style color header headers cookie cookies
		param params parameter query endpoint host route routes page link button form template view prefix suffix format pattern regex regexp re env var ttl expiry
		expires expired expiration age lifetime count limit status state required strength alg algo algorithm scheme provider issuer audience scope scopes
		usage description desc purpose source location table column columns cols event action changed sent heading note info subject context domain method mode version
		enabled at on by visible autocomplete ref service group account selector tests`)
	// Before it.
	aboutBefore = set(`err error errors label labels msg message messages title placeholder hint is has show hide invalid wrong missing bad min max no forgot forgotten
		i18n continuation column col event with without`)
)

// words splits a name into its words, in small letters.
func words(name string) []string {
	var out []string
	add := func(w string) {
		if w = strings.ToLower(w); w == "" {
			return
		}
		// "dbpasswordfile"
		if at := inWordRE.FindStringIndex(w); at != nil {
			for _, s := range []string{w[:at[0]], w[at[0]:at[1]], w[at[1]:]} {
				if s != "" && s != "s" {
					out = append(out, s)
				}
			}
			return
		}
		out = append(out, w)
	}
	upper := func(i int) bool { return i < len(name) && name[i] >= 'A' && name[i] <= 'Z' }
	lower := func(i int) bool { return i < len(name) && name[i] >= 'a' && name[i] <= 'z' }
	digit := func(i int) bool { return i < len(name) && name[i] >= '0' && name[i] <= '9' }
	from := 0
	for i := range len(name) {
		switch {
		case !alnum(name[i]):
			add(name[from:i])
			from = i + 1
		case i > from && (upper(i) && (!upper(i-1) || lower(i+1)) || digit(i) != digit(i-1)):
			add(name[from:i])
			from = i
		}
	}
	add(name[from:])
	return out
}

// secretWord: the word at i of a name says that it is about a secret.
func secretWord(w []string, i int) bool {
	s := w[i]
	return inWordRE.MatchString(s) || shortWordRE.MatchString(s) && !notShort[s] || s == "key" && i > 0 && keyOf[w[i-1]]
}

// holdsSecretByName: the setting of that name holds a secret, and not
// something about one ("passwordLabel", "errPassword").
func holdsSecretByName(name string) bool {
	w := words(name)
	first, last := -1, -1
	for i := range w {
		if secretWord(w, i) {
			last = i
			if first < 0 {
				first = i
			}
		}
	}
	if last < 0 {
		return false
	}
	for _, s := range w[last+1:] {
		if aboutAfter[s] || strings.HasPrefix(s, "iz") || strings.HasPrefix(s, "is") { // "tokenizer"
			return false
		}
	}
	return !slices.ContainsFunc(w[:first], func(s string) bool { return aboutBefore[s] })
}

// ---- where the value is ----------------------------------------------------------

var (
	// What can be between a name and its value: a type ("password: String ="),
	// other names ("password, err :="), the sign.
	typedRE = regexp.MustCompile(`^(?::[ \t]*|[ \t]+)[*&]?[A-Za-z_\[][\w.\[\]*<>]*[?!]?(?:[ \t]*\|[ \t]*\w+)*[ \t]*=[^=>]`)
	alsoRE  = regexp.MustCompile(`^[ \t]*(?:,[ \t]*[A-Za-z_][\w.]*[ \t]*)+:?=[^=>]`)
	signRE  = regexp.MustCompile(`^[ \t]*(?::=|=>|={1,3}|!==?|\?\?=?|\|\|=?|\+=|\?=|:-|:)`)
	envRE   = regexp.MustCompile(`(?:^|\n)[ \t]*ENV[ \t]+$`) // ENV PASSWORD ...
	sqlRE   = regexp.MustCompile(`^(?i:password)[ \t]+'`)    // ALTER ROLE app PASSWORD '...'
	plistRE = regexp.MustCompile(`^</key>\s*<string>`)
	asideRE = regexp.MustCompile(`^[ \t]*\([^()\n]*\):`)                          // Password (staging): ...
	confRE  = regexp.MustCompile(`^[ \t]+["'][^"'\n]+["'][ \t]*;?[ \t]*(?:\n|$)`) // password "...";
	indexRE = regexp.MustCompile(`^\[\w*\]`)                                      // password[] =
	noteRE  = regexp.MustCompile(`^(?:[ \t]*/\*[^*\n]*\*/|[ \t]*//[^\n]*\n)`)     // password /* note */ =
	// name="password" value="...", and in YAML "- name: PASSWORD", "value:".
	valueOfRE = regexp.MustCompile(`^[ \t\r\n]*(?:[\w-]+=(?:"[^"<>]*"|'[^'<>]*')[ \t\r\n]+)*,?[ \t\r\n]*["']?[vV]alue["']?[ \t]*[=:]`)
	// The names before one of several that are set at once.
	severalRE = regexp.MustCompile(`^[ \t]*(?:(?:var|let|const)[ \t]+)?\(?(?:[A-Za-z_][\w.]*[ \t]*,[ \t]*)+$`)
	givesRE   = regexp.MustCompile(`(?:^|\.)(?i:set|with|use|hash|encrypt|check|verify|generate)\w*$`) // SetPassword("...")
	cellRE    = regexp.MustCompile("^[ \t`]*\\|[ \t`]*")                                               // | password | ... |
	// What sets or reads a setting by its name: Setenv("PASSWORD", "...").
	setterRE = regexp.MustCompile(`(?i)(?:env|set|put|add|with|field|flag|string|stringvar|default|option|or|define|header|arg|param|var|get|lookup|config|secret|append)\w?\(["'\x60]$`)

	// What can be around the string that is the value: a list, a conversion.
	listRE = regexp.MustCompile(`^(?:&?\[[0-9.]*\][ \t]*\w*[ \t]*\{|[\[{(])[ \t\r\n]*`)
	castRE = regexp.MustCompile(`^(?i:(?:[\w.]*\.)?(?:\[\](?:byte|rune)|buffer\.from|bytes?|string|str|some|data|ptr|pointer|to_?string|string::from|strings\.\w+|secret\w*))[ \t]*\([ \t]*`)
	openRE = regexp.MustCompile(`^(?:[bBrRuUfFlL@$]{0,2}|#+)(\\*)(["'\x60])`)
	// x || "the last resort", either ? "of" : "two".
	elseRE = regexp.MustCompile(`^[^\[\n"'\x60;{}#]*?(?:\|\||\?\??|\?[^\[\n"'\x60;{}#]*:|\bor)[ \t]*["']`)
	alsoOr = regexp.MustCompile(`^[ \t]*(?:\|\||\?\?|or\b|:)[ \t]*["']`)
)

// assigned looks at one place in the text where a secret setting is named.
type assigned struct {
	text  string
	kind  fileKind
	work  int // how many more bytes of values may be looked at
	found func(from, to int, clean bool) bool

	name     string
	from, to int  // where the name is
	in       byte // the quotes it is between, as far as its line shows
	lexed    int  // how far that is known
	q        byte
}

// quote is which quotes the place at to is between, 0 if none.
func (p *assigned) quote(to int) byte {
	for ; p.lexed < to; p.lexed++ {
		switch c := p.text[p.lexed]; {
		case c == '\n':
			p.q = 0
		case c == '\\' && p.q != '`':
			p.lexed++
		case p.q == 0 && (c == '"' || c == '\'' || c == '`'):
			p.q = c
		case c == p.q:
			p.q = 0
		}
	}
	return p.q
}

func (p *assigned) ahead(at, n int) string {
	return p.text[min(at, len(p.text)):min(at+n, len(p.text))]
}

func (p *assigned) skip(at int, over string) int {
	for at < len(p.text) && strings.IndexByte(over, p.text[at]) >= 0 {
		at++
	}
	return at
}

// values calls found with each value the setting is given here. It is false
// if found was.
func (p *assigned) values() bool {
	before := p.text[max(0, p.from-200):p.from]
	if strings.HasSuffix(before, "/") && !strings.HasSuffix(before, "//") { // a path
		return true
	}
	line := before[strings.LastIndexByte(before, '\n')+1:]
	option := strings.HasPrefix(p.text[p.from:p.to], "--")
	at := p.to
	closed := false // the name is a string of its own
	if m := openRE.FindStringSubmatch(p.ahead(at, 20)); m != nil && len(m[0]) == len(m[1])+1 {
		closed = true
		at += len(m[0])
	}
	outside := strings.TrimRight(before, "\"'`\\")                           // what is before such a string
	if closed && strings.HasSuffix(strings.TrimRight(outside, " \t"), "?") { // ok ? "pass" : "fail"
		return true
	}
	call := strings.HasPrefix(p.ahead(at, 1), ")")
	at = p.skip(at, ")]?!*")
	if p.kind == settingsFile {
		at += max(0, len(asideRE.FindString(p.ahead(at, 60)))-1)
	}
	at += len(indexRE.FindString(p.ahead(at, 20)))
	at += len(noteRE.FindString(p.ahead(at, 200)))
	ahead := p.ahead(at, 400)
	if ahead == "" {
		return true
	}
	sign, listed, pair := "", false, false
	which := 0 // of several values, the one that is meant
	switch {
	case ahead[0] == '>' && strings.HasSuffix(before, "<"):
		return p.element(at+1, "</"+p.name)
	case ahead[0] == '<' && plistRE.MatchString(ahead):
		return p.element(at+len(plistRE.FindString(ahead)), "</string>")
	case !closed && ahead[0] == ' ' && envRE.MatchString(before):
		sign = "="
	case !closed && typedRE.MatchString(ahead):
		at, sign = at+len(typedRE.FindString(ahead))-1, "="
	case !closed && p.in == 0 && alsoRE.MatchString(ahead):
		at, sign = at+len(alsoRE.FindString(ahead))-1, "="
	case option && ahead[0] == ' ', // --password x
		p.kind == settingsFile && confRE.MatchString(ahead) && lineStartRE.MatchString(line):
		sign = "="
	case ahead[0] == '(' && givesRE.MatchString(p.name):
	case p.kind == settingsFile && ahead[0] == ' ' && cellRE.MatchString(ahead) && strings.HasSuffix(strings.TrimRight(before, " \t`"), "|"):
		at, sign = at+len(cellRE.FindString(ahead)), "|"
	case signRE.MatchString(ahead):
		m := signRE.FindString(ahead)
		at, sign = at+len(m), strings.TrimLeft(m, " \t")
		if !closed && severalRE.MatchString(line) {
			which = strings.Count(line, ",")
		}
	case (closed || ahead[0] == '\n') && valueOfRE.MatchString(ahead):
		at, sign = at+len(valueOfRE.FindString(ahead)), ":"
	case closed && strings.HasPrefix(strings.TrimLeft(ahead, " \t"), ","):
		at = p.skip(at, " \t") + 1
		constant := upperRE.MatchString(p.name)
		switch {
		case outside == before || strings.HasSuffix(before, "`") || call && !constant:
			return true
		case option || setterRE.MatchString(before):
		case constant:
			listed = true
		default: // ("password", "...") and no more
			listed, pair = true, true
			if o := strings.TrimRight(outside, " \t"); o == "" || strings.IndexByte("({[", o[len(o)-1]) < 0 {
				return true
			}
		}
	case !closed && sqlRE.MatchString(p.name+ahead[:min(20, len(ahead))]):
	default:
		return true
	}
	spaced := p.skip(at, " \t") > at
	at += len(noteRE.FindString(p.ahead(at, 200)))
	at = p.skip(at, " \t")
	if n := p.skip(at, " \t\r\n"); n > at && strings.Count(p.text[at:n], "\n") == 1 {
		if m := openRE.FindStringSubmatch(p.ahead(n, 20)); m != nil && m[2] != "`" {
			at = n
		}
	}
	// The quote ends the string the name is in: no value follows.
	if p.in != 0 && !closed && at < len(p.text) && p.text[at] == p.in {
		if rest := strings.TrimLeft(p.ahead(at+1, 80), " \t"); rest == "" || strings.IndexByte("\r\n+,;:.)]}&|<>/=", rest[0]) >= 0 {
			return true
		}
	}
	first := at
	for ; which > 0; which-- {
		if at = p.next(at); at < 0 {
			at = first
			break
		}
	}
	list := false
	for range 4 {
		ahead = p.ahead(at, 200)
		if m := castRE.FindString(ahead); m != "" {
			at += len(m)
		} else if m := listRE.FindString(ahead); m != "" {
			at += len(m)
			list = true
		} else {
			break
		}
	}
	for n := 0; p.work >= 0; n++ { // if it runs out, eachAssigned says so
		p.work -= 16
		m := openRE.FindStringSubmatch(p.ahead(at, 20))
		if m == nil && n == 0 && p.in == 0 && sign != "" {
			if or := elseRE.FindString(p.ahead(at, 200)); or != "" {
				at += len(or) - 1
				m = openRE.FindStringSubmatch(p.ahead(at, 20))
			}
		}
		if m == nil {
			return n > 0 || sign == "" || list && p.kind == codeFile && p.in == 0 || p.bare(first, sign, spaced)
		}
		from := at + len(m[0])
		to, next, ok := p.end(from, len(m[1]), m[2][0])
		after := strings.TrimLeft(p.ahead(next, 40), " \t")
		if list && strings.HasPrefix(after, ":") { // it is the next name
			return true
		}
		if end := strings.TrimLeft(after, "\r\n\t ,"); pair && ok && end != "" && strings.IndexByte(")}]", end[0]) < 0 {
			return true
		}
		// "session-" + id
		start := strings.HasPrefix(after, "+") && openRE.FindString(strings.TrimLeft(after[1:], " \t\r\n")) == ""
		if v := p.text[from:to]; !p.notSecret(v, listed) && !(start && startRE.MatchString(v)) &&
			!p.found(from, to, ok && m[1] == "" && m[2] != "`" && alone(v) && !p.goesOn(next, sign)) {
			return false
		}
		if or := alsoOr.FindString(p.ahead(next, 40)); or != "" && !list {
			at = next + len(or) - 1
			continue
		}
		if at = p.skip(next, " \t\r\n"); !list || at >= len(p.text) || p.text[at] != ',' {
			return true
		}
		at = p.skip(at+1, " \t\r\n")
	}
	return true
}

// next is where the value after the one at at is, -1 if its line has none.
func (p *assigned) next(at int) int {
	q := byte(0)
	for end := min(len(p.text), at+maxValue); at < end && p.text[at] != '\n'; at++ {
		switch c := p.text[at]; {
		case q != 0 && c == '\\' && q != '`':
			at++
		case q != 0 && c == q:
			q = 0
		case q == 0 && (c == '"' || c == '\'' || c == '`'):
			q = c
		case q == 0 && c == ',':
			return p.skip(at+1, " \t")
		}
	}
	return -1
}

// end is where the string that starts at from ends, and where the text goes
// on. esc is how many backslashes its quotes have. ok is false if it is not
// closed: then it is taken to end with its line.
func (p *assigned) end(from, esc int, q byte) (to, next int, ok bool) {
	text := p.text[:min(len(p.text), from+maxValue)]
	if strings.HasPrefix(text[from:], string([]byte{q, q})) { // """
		if i := strings.Index(text[from+2:], string([]byte{q, q, q})); i >= 0 {
			return from + 2 + i, from + 2 + i + 3, true
		}
		return len(text), len(text), false
	}
	line := len(text)
	slashes := 0
	for i := from; i < len(text); i++ {
		switch c := text[i]; {
		case c == '\\' && q != '`':
			slashes++
			continue
		case c == q && (esc > 0 && slashes <= esc || esc == 0 && slashes%2 == 0):
			if q != '`' && i > from && i+1 < len(text) && text[i+1] == q && slashes == 0 { // 'it''s'
				i++
				break
			}
			if esc > 0 {
				return i - slashes, i + 1, true
			}
			return i, i + 1, true
		case c == '\n' && q != '`' && slashes == 0:
			return i, i, false
		case c == '\n' && line == len(text):
			line = i
		}
		slashes = 0
	}
	return line, line, false
}

// goesOn: more of the value may follow its first string, which ends at at.
func (p *assigned) goesOn(at int, sign string) bool {
	rest := strings.TrimLeft(p.ahead(at, 80), " \t")
	if rest == "" {
		return at < len(p.text)
	}
	compared := strings.HasSuffix(sign, "==") || strings.HasPrefix(sign, "!=")
	if rest[0] == p.in || strings.HasPrefix(rest, "&&") || compared && strings.HasPrefix(rest, "||") {
		return false
	}
	return strings.IndexByte("+.&|\\\"'`$%", rest[0]) >= 0
}

// alone: the value can be nothing but one, so that it can be blanked out. In
// "password="+evil+"" it is no string at all.
func alone(v string) bool {
	return valueRE.MatchString(v) && (alnum(v[0]) || v[0] == '_' || alnum(v[len(v)-1]) || v[len(v)-1] == '_')
}

// element: <password>value</password>.
func (p *assigned) element(at int, end string) bool {
	v, _, ok := strings.Cut(p.ahead(at, maxValue), end)
	return !ok || p.notSecret(v, false) || p.found(at, at+len(v), alone(v))
}

var (
	lineStartRE = regexp.MustCompile(`^[ \t]*(?:(?:[-*>$#]|//|--)[ \t]+)?(?:\*\*)?(?:(?:export|ENV|ARG|set|readonly|local|declare)[ \t]+(?:-\w+[ \t]+)?|(?:Environment|environment)=["']?)?["'\x60]?$`)
	commentedRE = regexp.MustCompile(`^[ \t]*(?:#|//|--|\*)`)
	flowRE      = regexp.MustCompile(`[{,][ \t]*["']?$`) // {user: x, password: y}
	commentRE   = regexp.MustCompile(`[ \t]+(?:#|//|[;|&]).*$`)
	upperRE     = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	// "password: |", "passwords:" and a list, "**password:**"
	blockRE = regexp.MustCompile(`^(?:[|>][+-]?[0-9]?[ \t]*\r?\n[ \t]+|[ \t]*\r?\n[ \t]*- |\*\*[ \t]+)`)
	entryRE = regexp.MustCompile(`^[\w.-]+:(?:[ \t]|$)`) // "- name: ..."
	// One word of a line.
	pieceRE = regexp.MustCompile(`^(?:\$?\{[^{}\s]*\}|[^\s"'\x60&;,<>{}\\])*`)
	callRE  = regexp.MustCompile(`^[&*!]*[A-Za-z_][\w.:]*\((?:[^)]*|.*\))[;,{]*$`)
)

// bare: a value without quotes. Blanked out only in a settings file, where it
// can't be code.
func (p *assigned) bare(at int, sign string, spaced bool) bool {
	if p.kind == settingsFile {
		m := blockRE.FindString(p.ahead(at, 200))
		at += len(m)
		spaced = spaced || m != ""
	}
	v, _, _ := strings.Cut(p.ahead(at, maxValue), "\n")
	if p.in != 0 {
		v, _, _ = strings.Cut(v, string(p.in))
	}
	before := p.text[max(0, p.from-200):p.from]
	line := before[strings.LastIndexByte(before, '\n')+1:]
	option := strings.HasPrefix(p.text[p.from:p.to], "--")
	first := lineStartRE.MatchString(line) || strings.Contains(p.text[p.to:at], "\n")
	tight := sign == "=" && (!spaced && p.text[at-2] != ' ' || option)
	comment := first && commentedRE.MatchString(line)
	whole := false
	switch {
	case sign == "|":
		v, _, _ = strings.Cut(v, "|")
		v = strings.Trim(v, " \t`")
	case comment && sign == ":" && spaced:
		whole = true
	case p.kind == settingsFile && sign == ":" && spaced && flowRE.MatchString(before):
		v = v[:strings.IndexAny(v+",", ",{}[]")]
	case first && p.kind == settingsFile && (sign == "=" || sign == ":" && spaced || sign == "?="), first && tight && upperRE.MatchString(p.name):
		whole = true
		v = commentRE.ReplaceAllString(v, "")
	case tight || sign == ":-":
		v = pieceRE.FindString(v)
		if !strings.Contains(v, "(") { // f(token=x)
			v, _, _ = strings.Cut(v, ")")
		}
	default:
		return true
	}
	if v = strings.TrimRight(v, " \t\r"); entryRE.MatchString(v) {
		return true
	}
	code := p.kind == codeFile && p.in == 0 && !comment
	if p.notSecret(v, code) || code && (isCodeWord(v) || callRE.MatchString(v)) {
		return true
	}
	return p.found(at, at+len(v), whole && p.kind == settingsFile && alone(v))
}

// ---- values ----------------------------------------------------------------------

var (
	// Filled in from elsewhere.
	fillRE = regexp.MustCompile(`\$\{[^{}]*\}|\$?\{\{.*?\}\}|\$\([^()]*\)|^\{[ ]*[\w.]+[ ]*[:(.].*\}$|^\{[a-z_]+(?:\[\w+\])?\}$|\$[A-Z_][A-Z0-9_]*\b|\\\([^()]*\)|%[+#]?[0-9.]*[sdvqxXtTw]|["'\x60][ \t]*\+.*?\+[ \t]*["'\x60]|<[^<>]*>`)
	varRE  = regexp.MustCompile(`^\$[A-Za-z_]\w*$`)
	// Not a value yet, or the word for what is wrong with one.
	placeholderRE = regexp.MustCompile(`(?i)^(?:change|replace|fill|insert|enter|paste)[-_ ]?(?:me|this|it|in|here|your)(?:\b|_)|\byour[-_ ]|^example\b|[-_ ]example$|^x{4,}|^(?:dummy|fake|placeholder|redacted)\b|^correct[- ]hors|` +
		`^(?:none|null|nil|true|false|undefined|required|optional|disabled|enabled|string|boolean|number|unset|empty|todo|tbd|unknown|invalid|expired|missing|current|changed|same-origin|include|omit)\b[,;)| ]*(?:string|null|undefined)?[,;)]*$|` +
		`/aws4_request$|^.{0,30}(?:\.\.\.|…)$`)
	pathRE    = regexp.MustCompile(`^(?:\.{0,2}|~|[a-z][\w.-]*)(?:/[\w.{}:*@-]*)+(?:[?#][\w=&{}%.-]*)?$`)
	addressRE = regexp.MustCompile(`^[a-z][a-z0-9+.-]*://[^\s@]*$|^[0-9]+(?:\.[0-9]+){3}$`)
	identRE   = regexp.MustCompile(`^[a-z][a-zA-Z]*(?:[_.:-][a-zA-Z]+)*[:-]?$|^X-[A-Za-z-]+$`)
	startRE   = regexp.MustCompile(`^[a-z]+(?:[_.:-][a-z]+)*[_:-]$`)
	partRE    = regexp.MustCompile(`^[a-z][a-z-]*:$`) // "ssh-key:${path}"
	// What can be the name of a secret: "session_token", "AccessToken".
	nameOfRE = regexp.MustCompile(`^[\w.:/\[\]-]+$`)
	digitRE  = regexp.MustCompile(`[0-9]`)
	mixedRE  = regexp.MustCompile(`[A-Za-z][0-9]|[0-9][A-Za-z]`)
	countRE  = regexp.MustCompile(`(?i)\b(?:characters?|letters|digits|least|most|minimum|maximum|min|max|bytes|bits|hex)\b`)
	// Words of a message or a description, and not of a list of random words.
	talk = set(`a an the is are was were be been has have had do does did can could may might must shall should will would of to in on at by for from with without
		and or but not no if when then than that this these those it its you your we our they their them he she his her who which what where how why all any each
		every one only same too as into about after before again also enter please try least most long short enough characters letters digits minimum maximum invalid
		required wrong incorrect missing expired forgot reset new old change changed current confirm choose set use using sign log in out up`)
)

// notSecret: the value of a secret setting is clearly something else. listed:
// it may be a name, one of several.
func (p *assigned) notSecret(v string, listed bool) bool {
	p.work -= len(v)
	v = strings.TrimSpace(v)
	for n := 0; ; n++ {
		if len(v) < 6 || strings.HasPrefix(v, hidden) && strings.Trim(v[len(hidden):], "\\\"'`,;) ") == "" {
			return true
		}
		rest := fillRE.ReplaceAllString(v, " ")
		if rest == v {
			break
		}
		if n == 3 {
			return false
		}
		v = strings.TrimSpace(rest)
	}
	switch {
	case constantRE.MatchString(v), placeholderRE.MatchString(v), addressRE.MatchString(v), partRE.MatchString(v), p.repeats(v),
		pathRE.MatchString(v) && (strings.Count(v, "/") > 1 || strings.ToLower(v) == v),
		p.kind == settingsFile && varRE.MatchString(v),
		listed && identRE.MatchString(v):
		return true
	// "token" is also a word of a language: if token == "channel".
	case strings.EqualFold(p.name, "token") && len(v) <= 8 && identRE.MatchString(v):
		return true
	}
	letters, same := 0, true
	for i := range len(v) {
		// The diff has a "?" for each letter that is not ASCII.
		if alnum(v[i]) || v[i] >= 0x80 || v[i] == '?' {
			letters++
		}
		same = same && v[i] == v[0] && v[i] != '?'
	}
	if same || letters < 4 { // "********", ")..."
		return true
	}
	// A sentence, by its small words. Not by what looks like them within a
	// random string.
	said, all := 0, strings.Fields(v)
	for _, w := range all {
		if talk[strings.ToLower(strings.Trim(w, ".,;:!?()\"'\\"))] {
			said++
		}
	}
	counts := !digitRE.MatchString(v) || countRE.MatchString(v) // "at least 8 characters"
	long := said >= 3 && len(all) >= 8 && !mixedRE.MatchString(v)
	w := words(v)
	for i := range w {
		if !secretWord(w, i) {
			continue
		}
		// It names the secret: "session_token", "Enter your password".
		if len(all) > 1 {
			return long || counts && (said > 0 || len(all) < 4)
		}
		return nameOfRE.MatchString(v)
	}
	return long || said >= 2 && counts
}

// repeats: the value says nothing that the name does not: verifyToken = "verify".
func (p *assigned) repeats(v string) bool {
	if !identRE.MatchString(v) {
		return false
	}
	name := words(p.name)
	return !slices.ContainsFunc(words(v), func(w string) bool { return !slices.Contains(name, w) })
}
