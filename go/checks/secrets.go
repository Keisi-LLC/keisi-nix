package checks

import (
	"math"
	"regexp"
	"slices"
	"strings"
)

// What looks like a password, key or token. Used twice: to tell the operator
// one was added, and to keep it from the AI providers. No flag ever quotes
// what was found. This is a best effort: no rules can know every password, and
// one that reads like a name or a message is taken for that (notSecret), or
// the reviewers would get little to read.

// secretTokens are forms only a credential has.
var secretTokens = regexp.MustCompile(strings.Join([]string{
	`-----BEGIN [A-Z0-9 ]*PRIVATE KEY`,
	`\bPuTTY-User-Key-File-`,
	`\bAGE-SECRET-KEY-1[0-9A-Z]{20,}`,
	`\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b`,
	`\bgh[pousr]_[A-Za-z0-9]{30,}`,
	`\bgithub_pat_[A-Za-z0-9_]{20,}`,
	`\bglpat-[A-Za-z0-9_-]{16,}`,
	`\bxox[abeoprs]-[A-Za-z0-9-]{10,}`,
	`\bxapp-[A-Za-z0-9-]{10,}`,
	`\bhooks\.slack\.com/services/[A-Za-z0-9]+/[A-Za-z0-9]+/[A-Za-z0-9]+`,
	`\bdiscord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+`,
	`\bAIza[0-9A-Za-z_-]{30,}`,
	`\bya29\.[0-9A-Za-z_-]{20,}`,
	`\bGOCSPX-[0-9A-Za-z_-]{20,}`,
	`\b(?:sk|rk|pk)_(?:live|test)_[0-9A-Za-z]{10,}`,
	`\bwhsec_[0-9A-Za-z+/=]{16,}`,
	`\bsk-[A-Za-z0-9_-]{20,}`,
	`\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}`,
	`\bre_[A-Za-z0-9]{6,}_[A-Za-z0-9]{16,}`,
	`\btskey-[a-z]+-[A-Za-z0-9-]{10,}`,
	`\bnpm_[A-Za-z0-9]{30,}`,
	`\bdop_v1_[0-9a-f]{32,}`,
	`\bhf_[A-Za-z0-9]{30,}`,
	`\bEAA[A-Za-z0-9]{60,}`,
	`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`,
	`\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{50,}`,
	`\$argon2(?:id|i|d)\$`,
	`\bBearer\s+[A-Za-z0-9._~+/-]{24,}`,
	`\bBasic\s+[A-Za-z0-9+/]{11,}[0-9+/=][A-Za-z0-9+/=]*`,
}, "|"))

var (
	// A password in an address: scheme://user:password@host.
	urlLoginRE = regexp.MustCompile(`://[^\s/:@"'\x60<>]*:([^\s/@"'\x60<>]{3,})@`)
	// <something secret> = "a value that looks random", in Go, JSON, YAML, env
	// files, HTML... Those that don't are in assigned.go.
	secretAssignRE = regexp.MustCompile(`(?i)[\w.-]*(?:secret|token|passw(?:or)?d|pwd|passphrase|pepper|api[_-]?key|private[_-]?key|access[_-]?key|signing[_-]?key|encryption[_-]?key|master[_-]?key|auth[_-]?key|hmac[_-]?key|credential)[\w.-]*["'\x60]?\]?[ \t]*(?::=|=>|==|=|:)[ \t]*(?:\[\]byte[ \t]*\([ \t]*)?(["'\x60]?)([^\s"'\x60,;<>]{8,})`)
	// Setenv("..._SECRET", "value").
	secretPairRE = regexp.MustCompile(`(?i)["'][\w.-]*(?:secret|token|passw(?:or)?d|passphrase|api[_-]?key|private[_-]?key|access[_-]?key|signing[_-]?key|encryption[_-]?key|credential)[\w.-]*["'][ \t]*,[ \t]*["']([^\s"']{8,})["']`)
	// <anything> = "a long random string".
	anyAssignRE = regexp.MustCompile(`\b\w[\w.-]*["'\x60]?\]?[ \t]*(?::=|=>|=|:)[ \t]*(?:\[\]byte[ \t]*\([ \t]*)?["'\x60]([A-Za-z0-9+/_=.~-]{32,512})["'\x60]`)
	// The checksum of a script or style a page loads: public.
	sriRE = regexp.MustCompile(`^sha(?:256-[A-Za-z0-9+/]{43}=|384-[A-Za-z0-9+/]{64}|512-[A-Za-z0-9+/]{86}==)$`)
	// A login given by its place and not by a name.
	loginREs = []*regexp.Regexp{
		regexp.MustCompile(`(?i)basic_?auth\w*\([^,\n]{0,200},[ \t]*["'\x60]([^"'\x60\n]{6,200})["'\x60]`),
		regexp.MustCompile(`PlainAuth\([^,\n]{0,200},[^,\n]{0,200},[ \t]*["\x60]([^"\x60\n]{6,200})["\x60]`),
		regexp.MustCompile(`\bcurl\b[^\n]{0,400}[ \t](?:-u|--user)[ \t=]*["']?[^\s:"'$]{1,100}:([^\s"']{6,200})`),
	}
	// What a value that is filled in from elsewhere starts with or holds.
	// The NAME of a setting (B2_SECRET_KEY), not its value.
	constantRE = regexp.MustCompile(`^[\[(]*[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\W*$`)
	filledRE   = regexp.MustCompile(`\$\{|\{\{|\$\(|\(|%[sdvq]|^[$%{<]|^os\.|^process\.env`)
)

// eachSecret calls found with where each thing that looks like a credential is in
// text, until f returns false. clean: text[from:to] is all of it, and can be
// nothing else (code, an address), so that it alone can be blanked out.
func eachSecret(text string, kind fileKind, found func(from, to int, clean bool) bool) {
	seen := map[[2]int]bool{}
	f := func(from, to int, clean bool) bool {
		seen[[2]int{from, to}] = true
		return found(from, to, clean)
	}
	after := func(i int) byte {
		if i < len(text) {
			return text[i]
		}
		return '\n'
	}
	for _, m := range secretTokens.FindAllStringIndex(text, -1) {
		// Some forms are only the start of one; half of a pair is not alone.
		clean := !tokenMoreRE.MatchString(string(after(m[1]))) && !pairedRE.MatchString(text[m[0]:m[1]])
		if !f(m[0], m[1], clean) {
			return
		}
	}
	if kind == sumsFile {
		return
	}
	for _, m := range urlLoginRE.FindAllStringSubmatchIndex(text, -1) {
		v := text[m[2]:m[3]]
		if v == hidden || strings.TrimSpace(fillRE.ReplaceAllString(v, "")) == "" || varRE.MatchString(v) {
			continue
		}
		rest := text[m[1]:]
		if i := strings.IndexAny(rest, "/ \t\r\n\"'`"); i >= 0 {
			rest = rest[:i]
		}
		if !f(m[2], m[3], alone(v) && !strings.Contains(rest, "@")) {
			return
		}
	}
	for _, m := range secretAssignRE.FindAllStringSubmatchIndex(text, -1) {
		v, quoted := text[m[4]:m[5]], m[2] != m[3]
		if !(quoted && random(v, 8, 2.5) || !quoted && random(v, 12, 3) && !isCodeWord(v)) {
			continue
		}
		end := strings.IndexByte(" \t\r\n", after(m[5])) >= 0
		if quoted {
			end = after(m[5]) == text[m[2]]
		}
		if !f(m[4], m[5], end && alone(v)) {
			return
		}
	}
	for _, m := range secretPairRE.FindAllStringSubmatchIndex(text, -1) {
		if v := text[m[2]:m[3]]; random(v, 8, 2.5) && !f(m[2], m[3], alone(v)) {
			return
		}
	}
	for _, m := range anyAssignRE.FindAllStringSubmatchIndex(text, -1) {
		v := text[m[2]:m[3]]
		if !sriRE.MatchString(v) && mixed(v) && random(v, 32, 4.2) && strings.Count(v, "/") < 4 && strings.Count(v, ".") < 3 && strings.Count(v, "-") < 4 &&
			!f(m[2], m[3], alone(v)) {
			return
		}
	}
	for _, re := range loginREs {
		for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
			v := text[m[2]:m[3]]
			if !filledRE.MatchString(v) && !constantRE.MatchString(v) && !placeholderRE.MatchString(v) && !f(m[2], m[3], alone(v)) {
				return
			}
		}
	}
	eachAssigned(text, kind, func(from, to int, clean bool) bool {
		return seen[[2]int{from, to}] || found(from, to, clean)
	})
}

var (
	// What a credential alone looks like. No dot, so no address; nothing that
	// code needs.
	valueRE = regexp.MustCompile(`^[A-Za-z0-9+/=_~-]+$`)
	// After a sure form: it goes on.
	tokenMoreRE = regexp.MustCompile(`^[A-Za-z0-9+/=_.~$\\-]`)
	// An AWS key id: the secret half is near, and looks like nothing.
	pairedRE = regexp.MustCompile(`^(?:AKIA|ASIA|ABIA|ACCA)`)
)

// holdsSecret: the text holds what looks like a credential.
func holdsSecret(text string, kind fileKind) bool {
	found := false
	eachSecret(text, kind, func(int, int, bool) bool { found = true; return false })
	return found
}

// hidden is what stands in for a credential in what an AI reviewer gets.
const hidden = "[hidden]"

// hideSecrets blanks out what looks like a credential in the lines, in place,
// and leaves the rest of each line. n is in how many lines. ok is false if it
// can't be sure of blanking out all of one and nothing but it (it has several
// lines, is put together from pieces, or runs on into something else): then
// the lines must not be sent at all. Both mistakes matter: what is left goes
// to the AI providers, and what is blanked out no reviewer sees.
func hideSecrets(lines []string, kind fileKind) (n int, ok bool) {
	for i, l := range lines {
		var at [][2]int
		ok = true
		eachSecret(l, kind, func(from, to int, clean bool) bool {
			at = append(at, [2]int{from, to})
			ok = clean
			return clean
		})
		if !ok {
			return n, false
		}
		if len(at) == 0 {
			continue
		}
		slices.SortFunc(at, func(a, b [2]int) int { return a[0] - b[0] })
		var b strings.Builder
		end := 0
		for k, x := range at {
			if k > 0 && x[0] < end { // the same one, found twice
				end = max(end, x[1])
				continue
			}
			b.WriteString(l[end:x[0]])
			b.WriteString(hidden)
			end = x[1]
		}
		b.WriteString(l[end:])
		lines[i] = b.String()
		n++
	}
	return n, !holdsSecretPlainly(strings.Join(lines, "\n"), kind)
}

// holdsSecretPlainly is holdsSecret of the text as it is, and with its
// strings put together.
func holdsSecretPlainly(text string, kind fileKind) bool {
	if holdsSecret(text, kind) {
		return true
	}
	p := plainText(text)
	return p != text && holdsSecret(p, kind)
}

// random: at least n characters, letters and digits both, and at least bits
// of entropy a character.
func random(v string, n int, bits float64) bool {
	if len(v) < n || filledRE.MatchString(v) || constantRE.MatchString(v) {
		return false
	}
	letter, digit := false, false
	for i := 0; i < len(v); i++ {
		c := v[i]
		digit = digit || c >= '0' && c <= '9'
		letter = letter || c|0x20 >= 'a' && c|0x20 <= 'z'
	}
	return letter && digit && entropy(v) >= bits
}

// mixed: small and capital letters both, so that a path, a slug or a hex
// digest is not taken for a key.
func mixed(v string) bool {
	return strings.ToLower(v) != v && strings.ToUpper(v) != v
}

// isCodeWord: an unquoted value that is a name in code (cfg.Token2), not a
// value.
func isCodeWord(v string) bool { return codeWordRE.MatchString(v) }

var codeWordRE = regexp.MustCompile(`^[&*!\[({]*[A-Za-z_]\w*(?:(?:\.|\[|\]|::|->)+\w*)+$`)

func entropy(s string) float64 {
	var n [256]int
	for i := 0; i < len(s); i++ {
		n[s[i]]++
	}
	e := 0.0
	for _, k := range n {
		if k > 0 {
			p := float64(k) / float64(len(s))
			e -= p * math.Log2(p)
		}
	}
	return e
}

var (
	secretNameRE = regexp.MustCompile(`(?i)^(?:\.env(?:[._-].*)?|.*\.env|\.envrc|\.netrc|_netrc|\.npmrc|\.pypirc|\.pgpass|\.htpasswd|\.git-credentials|\.dockercfg|\.vault[_-]?(?:pass|token).*|id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?(?:[._-].*)?|` +
		`.*\.(?:pem|key|p8|p12|pfx|jks|jceks|keystore|kdbx?|asc|gpg|pgp|ppk|ovpn|age|agekey|tfstate|tfvars)(?:\.(?:bak|old|backup))?|` +
		`(?:credentials?|secrets?|passwords?|service[_-]?account.*|client[_-]?secret.*)(?:\.(?:ya?ml|json|toml|ini|conf|cfg|txt|csv|env|enc|xml|properties|sops\..*|enc\..*))?)$`)
	secretDirRE = regexp.MustCompile(`(?i)(?:^|/)(?:\.ssh|\.aws|\.gnupg|\.kube|secrets|credentials)/`)
	exampleRE   = regexp.MustCompile(`(?i)[._-](?:example|sample|template|dist)$`)
)

// secretName: a file whose name says it holds secrets.
func secretName(p string) bool {
	if i := strings.LastIndexByte(p, '/'); secretNameRE.MatchString(p[i+1:]) {
		return true
	}
	// Code kept in a directory of that name is judged by what it says.
	return secretDirRE.MatchString("/"+p) && !isCodeName(p)
}

// Why a file is kept back.
const (
	WithheldName    = "name"    // a file of that name usually holds secrets
	WithheldContent = "content" // something in it looks like a key, password or token
)

// Withhold reports whether a file looks like it holds secrets, so that it
// must not be sent to an AI provider as it is, and why ("" if it may be). It
// errs on keeping back: an example file (".env.example") is kept back by its
// name.
func Withhold(path, content string) string {
	if secretName(path) {
		return WithheldName
	}
	if holdsSecretPlainly(content, kindOf(path)) {
		return WithheldContent
	}
	return ""
}

func secrets(c *change) *Flag {
	var byName, byContent, inTests []string
	for _, f := range c.files {
		if f.new == "" {
			continue
		}
		if secretName(f.new) && !exampleRE.MatchString(f.new) && (len(f.added) > 0 || f.old != f.new) {
			byName = append(byName, f.new)
		}
		added := strings.Join(f.added, "\n")
		if !holdsSecretPlainly(added, kindOf(f.paths()...)) {
			continue
		}
		if f.isTest() || isOtherTest(f.new) {
			inTests = append(inTests, f.new)
		} else {
			byContent = append(byContent, f.new)
		}
	}
	files := append(append(byContent, byName...), inTests...)
	switch {
	case len(byContent)+len(byName) > 0:
		return flag(IDSecrets, Look, "Something that looks like a password or key is in the code", files,
			about("Something added looks like a real key, password or token in", byContent),
			about("These files usually hold secrets:", byName),
			about("In tests only:", inTests),
			"If it is real, anyone who can read the repository has it: replace it.")
	case len(inTests) > 0:
		return flag(IDSecrets, Notice, "Something in the tests looks like a password or key", files,
			"It is probably made up, but a real one would be readable to anyone with the repository.")
	}
	return nil
}
