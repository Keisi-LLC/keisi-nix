package checks

import (
	"regexp"
	"strings"
	"unicode"

	"keisi.dev/keisi-nix/go/review"
)

// Login, session and permission code, by file name and by what the changed
// lines mention. A removed line matters as much as an added one: deleting a
// check is how access usually goes wrong.

// authParts are the words of a path that mark such a file.
var authParts = map[string]bool{}

func init() {
	for _, w := range strings.Fields(`auth authn authz oauth oidc sso saml login logins logout signin signup signon
		session sessions cookie cookies csrf xsrf password passwords passwd passkey passkeys webauthn totp mfa otp twofactor
		token tokens jwt permission permissions perms role roles acl rbac access admin admins middleware guard guards
		security secrets crypto invite invites invitation invitations account accounts impersonate sudo`) {
		authParts[w] = true
	}
}

// pathWords splits a path into lower-case words, at punctuation and at
// capitals ("internal/db/ParentLogin.go": internal db parent login go).
func pathWords(p string) []string {
	var b strings.Builder
	prev := ' '
	for _, r := range p {
		switch {
		case !unicode.IsLetter(r) && !unicode.IsDigit(r):
			b.WriteByte(' ')
		case unicode.IsUpper(r) && unicode.IsLower(prev):
			b.WriteByte(' ')
			b.WriteRune(unicode.ToLower(r))
		default:
			b.WriteRune(unicode.ToLower(r))
		}
		prev = r
	}
	return strings.Fields(b.String())
}

func isAuthPath(p string) bool {
	if isProse(p) {
		return false
	}
	prev := ""
	for _, w := range pathWords(p) {
		// "log_in", "PassKeys": one word in two.
		if authParts[w] || authParts[prev+w] {
			return true
		}
		prev = w
	}
	return false
}

var (
	// A check, or what one is made of.
	authStrong = regexp.MustCompile(`(?i)\b\w*(?:authori[sz]|authentic|unauth|forbidden|permission|password|passwd|passphrase|passkey|webauthn|csrf|xsrf|samesite|httponly|setcookie|set-cookie|constanttimecompare|impersonat)\w*|\b(?:bcrypt|argon2|scrypt|pbkdf2)\w*` +
		`|\b(?:is|are|has|have|can|may|must|require|ensure|check|assert|verify|validate|valid|allow|deny|only|with|without|skip|bypass|ignore|disable|no)_?(?:super|co_?op|site|platform|tenant)?_?(?:admin|auth|login|signed|session|role|access|owner|member|user|parent|staff|fleet|account|manager|manage|contentmanager|editor|token|scope|tenant|edit|view|delete)\w*`)
	// Words such code uses, and other code too.
	authWeak = regexp.MustCompile(`(?i)\b\w*(?:session|cookie|token|login|logout|log_?in|sign_?in|admin|role)\w*|\bauth(?:n|z|ed|s)?\b|\bauth_\w+|(?-i:\b[aA]uth[A-Z]\w*|\b\w+Auth(?:[A-Z_]\w*)?\b)`)
)

func auth(c *change) *Flag {
	var files, byPath, gone, put, weak []string
	extraPath, extraWord := []*regexp.Regexp(nil), []*regexp.Regexp(nil)
	if p := c.in.Patterns; p != nil {
		extraPath, extraWord = p.paths, p.words
	}
	var near []string // files with weak words only
	for _, f := range c.files {
		// Build settings and module lists have checks of their own.
		if f.isTest() || f.any(isSums) || f.any(isStyle) || f.any(review.IsSensitive) || f.any(isProse) && !f.any(isCodeName) {
			continue
		}
		strong, some, real := false, false, f.binary || !f.hunks
		for i, set := range [][]string{f.removed, f.added} {
			for _, l := range set {
				real = real || !isRemark(l)
				l = plainText(l)
				w := authStrong.FindAllString(l, -1)
				for _, re := range extraWord {
					w = append(w, re.FindAllString(l, -1)...)
				}
				if len(w) > 0 {
					strong = true
					if i == 0 {
						gone = append(gone, w...)
					} else {
						put = append(put, w...)
					}
				} else if w := authWeak.FindAllString(l, -1); len(w) > 0 {
					some = true
					weak = append(weak, w...)
				}
			}
		}
		// A file that is about it by name counts for any change but a remark.
		if real && (f.any(isAuthPath) || f.any(func(p string) bool { return matchAny(extraPath, p) })) {
			byPath, strong = append(byPath, f.name()), true
		}
		switch {
		case strong:
			files = append(files, f.name())
		case some:
			near = append(near, f.name())
		}
	}
	if len(files) == 0 && len(near) > 0 {
		return flag(IDAuth, Notice, "Touches code near login or permissions", near, about("Changed lines mention", weak))
	}
	if len(files) == 0 {
		return nil
	}
	// What was taken away and not put back comes first: it is what a missing
	// check looks like.
	back := map[string]bool{}
	for _, s := range put {
		back[s] = true
	}
	var lost []string
	for _, s := range unique(gone) {
		if !back[s] {
			lost = append(lost, s)
		}
	}
	return flag(IDAuth, Look, "Login or permission code changed", files,
		about("Removed, and not added again:", lost),
		about("Changed lines mention", append(append([]string{}, put...), gone...)),
		about("Files that are about it by name:", short(byPath)))
}

// isRemark: a line that is empty or only a // comment. ("//go:" lines are
// instructions to the compiler.)
func isRemark(l string) bool {
	l = strings.TrimSpace(l)
	return l == "" || strings.HasPrefix(l, "//") && !strings.HasPrefix(l, "//go:") && !strings.HasPrefix(l, "//export")
}

func matchAny(res []*regexp.Regexp, s string) bool {
	for _, re := range res {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

func isStyle(p string) bool { return ext(p) == ".css" || ext(p) == ".svg" }

// isCodeName: a name that runs whatever its ending says.
func isCodeName(p string) bool {
	switch ext(p) {
	case ".go", ".templ", ".js", ".ts", ".sql", ".sh", ".py":
		return true
	}
	return false
}
