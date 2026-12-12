package checks

import (
	"math"
	"regexp"
	"strings"
)

// What looks like a password, key or token. Used twice: to tell the operator
// one was added, and to keep a file that holds one from the AI providers. No
// flag ever quotes what was found.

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
}, "|"))

var (
	// A password in an address: scheme://user:password@host.
	urlLoginRE = regexp.MustCompile(`://[^\s/:@"'\x60<>]*:([^\s/@"'\x60<>]{3,})@`)
	// <something secret> = "value", in Go, JSON, YAML, env files, HTML...
	secretAssignRE = regexp.MustCompile(`(?i)[\w.-]*(?:secret|token|passw(?:or)?d|pwd|passphrase|pepper|api[_-]?key|private[_-]?key|access[_-]?key|signing[_-]?key|encryption[_-]?key|master[_-]?key|auth[_-]?key|hmac[_-]?key|credential)[\w.-]*["'\x60]?\]?[ \t]*(?::=|=>|==|=|:)[ \t]*(?:\[\]byte[ \t]*\([ \t]*)?(["'\x60]?)([^\s"'\x60,;<>]{8,})`)
	// Setenv("..._SECRET", "value").
	secretPairRE = regexp.MustCompile(`(?i)["'][\w.-]*(?:secret|token|passw(?:or)?d|passphrase|api[_-]?key|private[_-]?key|access[_-]?key|signing[_-]?key|encryption[_-]?key|credential)[\w.-]*["'][ \t]*,[ \t]*["']([^\s"']{8,})["']`)
	// <anything> = "a long random string".
	anyAssignRE = regexp.MustCompile(`\b\w[\w.-]*["'\x60]?\]?[ \t]*(?::=|=>|=|:)[ \t]*(?:\[\]byte[ \t]*\([ \t]*)?["'\x60]([A-Za-z0-9+/_=.~-]{32,512})["'\x60]`)
	// The checksum of a script or style a page loads: public.
	sriRE = regexp.MustCompile(`^sha(?:256-[A-Za-z0-9+/]{43}=|384-[A-Za-z0-9+/]{64}|512-[A-Za-z0-9+/]{86}==)$`)
	// What a value that is filled in from elsewhere starts with or holds.
	// The NAME of a setting (B2_SECRET_KEY), not its value.
	constantRE = regexp.MustCompile(`^[\[(]*[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\W*$`)
	filledRE   = regexp.MustCompile(`\$\{|\{\{|\$\(|\(|%[sdvq]|^[$%{<]|^os\.|^process\.env`)
)

// eachSecret calls f with where each thing that looks like a credential is in
// text, until f returns false. sums: the file is a list of checksums, where
// only the sure forms count.
func eachSecret(text string, sums bool, f func(from, to int) bool) {
	for _, m := range secretTokens.FindAllStringIndex(text, -1) {
		if !f(m[0], secretEnd(text, m[1])) { // some forms are only the start of one
			return
		}
	}
	if sums {
		return
	}
	for _, m := range urlLoginRE.FindAllStringSubmatchIndex(text, -1) {
		if v := text[m[2]:m[3]]; v != hidden && !filledRE.MatchString(v) && !f(m[2], m[3]) {
			return
		}
	}
	for _, m := range secretAssignRE.FindAllStringSubmatchIndex(text, -1) {
		v, quoted := text[m[4]:m[5]], m[2] != m[3]
		if (quoted && random(v, 8, 2.5) || !quoted && random(v, 12, 3) && !isCodeWord(v)) && !f(m[4], secretEnd(text, m[5])) {
			return
		}
	}
	for _, m := range secretPairRE.FindAllStringSubmatchIndex(text, -1) {
		if random(text[m[2]:m[3]], 8, 2.5) && !f(m[2], m[3]) {
			return
		}
	}
	for _, m := range anyAssignRE.FindAllStringSubmatchIndex(text, -1) {
		v := text[m[2]:m[3]]
		if !sriRE.MatchString(v) && mixed(v) && random(v, 32, 4.2) && strings.Count(v, "/") < 4 && strings.Count(v, ".") < 3 && strings.Count(v, "-") < 4 && !f(m[2], m[3]) {
			return
		}
	}
}

// secretEnd goes on from i to where a value surely ends. Not past a
// parenthesis: code must not be taken for the rest of a password.
func secretEnd(text string, i int) int {
	for i < len(text) && !strings.ContainsRune(" \t\r\n\"'`()", rune(text[i])) {
		i++
	}
	return i
}

// holdsSecret: the text holds what looks like a credential.
func holdsSecret(text string, sums bool) bool {
	found := false
	eachSecret(text, sums, func(int, int) bool { found = true; return false })
	return found
}

// hidden is what stands in for a credential in what an AI reviewer gets.
const hidden = "[hidden]"

// secretBlockRE: a credential of several lines, which hideSecrets can't find
// the end of.
var secretBlockRE = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY|\bPuTTY-User-Key-File-`)

// hideSecrets blanks out what looks like a credential in the lines, in place,
// and leaves the rest of each line. n is in how many lines. ok is false if
// something is left that still looks like one (it has several lines, or is
// put together from pieces): then the lines must not be sent at all.
func hideSecrets(lines []string, sums bool) (n int, ok bool) {
	for i, l := range lines {
		if secretBlockRE.MatchString(l) {
			return n, false
		}
		was := l
		for range 100 { // one at a time, from the front: they may overlap
			from, to := -1, -1
			eachSecret(l, sums, func(a, b int) bool { from, to = a, b; return false })
			if from < 0 {
				break
			}
			l = l[:from] + hidden + l[to:]
		}
		if l != was {
			lines[i] = l
			n++
		}
	}
	return n, !holdsSecretPlainly(strings.Join(lines, "\n"), sums)
}

// holdsSecretPlainly is holdsSecret of the text as it is, and with its
// strings put together.
func holdsSecretPlainly(text string, sums bool) bool {
	if holdsSecret(text, sums) {
		return true
	}
	p := plainText(text)
	return p != text && holdsSecret(p, sums)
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
	if holdsSecretPlainly(content, isSums(path)) {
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
		if !holdsSecretPlainly(added, f.any(isSums)) {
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
