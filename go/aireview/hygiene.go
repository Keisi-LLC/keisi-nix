package aireview

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"keisi.dev/keisi-nix/go/aireview/client"
)

// What a model writes ends on a page next to the Ship button, and the model
// has just read whatever the diff's author wanted it to read. So its texts
// are made inert here: one line of printable ASCII, cut to a length, with
// no web address anything could turn into a link.

// typography is what models write for plain ASCII.
var typography = strings.NewReplacer(
	"‘", "'", "’", "'", "‚", "'", "′", "'",
	"“", `"`, "”", `"`, "„", `"`, "″", `"`,
	"‐", "-", "‑", "-", "‒", "-", "–", "-", "—", "-", "−", "-",
	"…", "...", " ", " ", " ", " ", " ", " ",
	"•", "-", "→", "->", "←", "<-", "≤", "<=", "≥", ">=", "×", "x",
)

// oneLine makes printable ASCII on one line: typographic punctuation becomes
// its ASCII form, runs of white space (line breaks included) one space, and
// every other character outside printable ASCII a '?' (controls, bidi and
// zero-width characters among them).
func oneLine(s string) string {
	s = typography.Replace(s)
	var b strings.Builder
	space := false
	for _, r := range s {
		if unicode.IsSpace(r) {
			space = b.Len() > 0
			continue
		}
		if space {
			b.WriteByte(' ')
			space = false
		}
		if r < 0x20 || r > 0x7e {
			r = '?'
		}
		b.WriteRune(r)
	}
	return b.String()
}

var (
	// scheme://host...: the scheme and everything after the host go.
	urlRe = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]{0,30}:/{2,}([^\s/?#"'<>()\[\]]*)[^\s"'<>()\[\]]*`)
	// What is left of one ("://" after something that is no scheme).
	looseRe = regexp.MustCompile(`:/{2,}`)
	// Schemes without slashes that act when followed.
	actRe = regexp.MustCompile(`(?i)\b(javascript|data|mailto|tel|sms|file|intent):`)
	// A bare host a phone might make a link of: www.x, host/path, or a name
	// under a common top-level domain. Not "http.Get" or "main.go".
	hostRe = regexp.MustCompile(`(?i)\b(?:www\.[a-z0-9.-]*[a-z0-9]|(?:[a-z0-9-]+\.)+[a-z]{2,24}/|(?:[a-z0-9-]+\.)+(?:com|net|org|io|dev|app|co|me|info|biz|xyz|ai|us|uk|eu|de|ru|cn|top|site|online|shop|link|page|cloud|gov|edu)\b)`)
)

// defang breaks web addresses up, keeping the host readable ("a new outside
// address: evil[.]example[.]com" is what a finding may well be about).
func defang(s string) string {
	dots := func(h string) string { return strings.ReplaceAll(h, ".", "[.]") }
	s = urlRe.ReplaceAllStringFunc(s, func(u string) string {
		h := urlRe.FindStringSubmatch(u)[1]
		if i := strings.LastIndexByte(h, '@'); i >= 0 {
			h = h[i+1:] // user:password@host
		}
		if h == "" {
			return "[address removed]"
		}
		return dots(h) + " [address shortened]"
	})
	s = looseRe.ReplaceAllString(s, ": ")
	s = actRe.ReplaceAllString(s, "$1 ")
	return hostRe.ReplaceAllStringFunc(s, dots)
}

const cutMark = " [cut]"

// plain is the whole treatment. max is a length in bytes.
func plain(s string, max int) string {
	s = defang(oneLine(s))
	if len(s) > max {
		s = strings.TrimRight(s[:max-len(cutMark)], " ") + cutMark
	}
	return s
}

// Sentences the model uses to say the work is done, or that it was not:
// the last field of its reply (schema.go).
const (
	statusReviewed    = "review-completed"
	statusNotReviewed = "could-not-review"
	statusSummed      = "summary-completed"
	statusNotSummed   = "could-not-summarise"
)

// rawFinding and the replies are exactly the schemas' fields (schema.go).
type rawFinding struct {
	Severity string `json:"severity"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Title    string `json:"title"`
	Why      string `json:"why"`
}

type securityReply struct {
	Findings []rawFinding `json:"findings"`
	Count    int          `json:"number_of_findings"`
	Status   string       `json:"status"`
}

type summaryReply struct {
	Summary string `json:"summary"`
	Status  string `json:"status"`
}

// maxRawFindings: a reply with more than this is not a review.
const maxRawFindings = 500

// parseReply turns the JSON document a model wrote into an Outcome. Every
// error is a *runError with CodeBadReply or CodeRefused; there is no other
// way to an Outcome that is Reviewed.
func parseReply(req client.Request, doc []byte) (client.Outcome, error) {
	var o client.Outcome
	switch req.Kind {
	case client.KindSecurity:
		var r securityReply
		if err := client.DecodeStrict(doc, &r); err != nil {
			return o, badReply("the reply is not the document asked for")
		}
		if r.Status == statusNotReviewed {
			return o, fail(client.CodeRefused, "the model says it could not do the review")
		}
		if r.Status != statusReviewed {
			return o, badReply("the reply does not say the review was completed")
		}
		if r.Findings == nil || r.Count != len(r.Findings) || len(r.Findings) > maxRawFindings {
			return o, badReply("the list of findings is missing, or not as long as the reply says")
		}
		fs, err := cleanFindings(req, r.Findings)
		if err != nil {
			return o, err
		}
		o = client.Outcome{Kind: req.Kind, Code: client.CodeReviewed, Findings: fs}
	case client.KindSummary:
		var r summaryReply
		if err := client.DecodeStrict(doc, &r); err != nil {
			return o, badReply("the reply is not the document asked for")
		}
		if r.Status == statusNotSummed {
			return o, fail(client.CodeRefused, "the model says it could not write the summary")
		}
		if r.Status != statusSummed {
			return o, badReply("the reply does not say the summary was completed")
		}
		o = client.Outcome{Kind: req.Kind, Code: client.CodeReviewed, Summary: plain(r.Summary, client.MaxSummary)}
	default:
		return o, badReply("bad kind")
	}
	if !wordy(o.Summary) && o.Kind == client.KindSummary {
		return client.Outcome{}, badReply("the summary is empty")
	}
	if err := o.Check(); err != nil {
		return client.Outcome{}, badReply("the reply is not valid: " + err.Error())
	}
	return o, nil
}

// wordy: a text with at least one letter in it ("???" is what a text in
// another script, or of nothing but hidden characters, has become).
func wordy(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' })
}

func cleanFindings(req client.Request, raw []rawFinding) ([]client.Finding, error) {
	fs := make([]client.Finding, 0, len(raw)) // never nil: an explicit empty list
	rank := map[client.Severity]int{client.High: 0, client.Medium: 1, client.Low: 2}
	for _, r := range raw {
		f := client.Finding{
			Severity: client.Severity(r.Severity),
			File:     knownFile(req, r.File),
			Line:     r.Line,
			Title:    plain(r.Title, client.MaxTitle),
			Why:      plain(r.Why, client.MaxWhy),
		}
		if _, ok := rank[f.Severity]; !ok {
			return nil, badReply("a finding has no valid severity")
		}
		if !wordy(f.Title) || !wordy(f.Why) {
			return nil, badReply("a finding has no text")
		}
		if f.File == "" || f.Line < 0 || f.Line > 10_000_000 {
			f.Line = 0
		}
		fs = append(fs, f)
	}
	sort.SliceStable(fs, func(i, j int) bool { return rank[fs[i].Severity] < rank[fs[j].Severity] })
	if n := len(fs); n > client.MaxFindings {
		// Say what is left out rather than leave it out quietly.
		left := fs[client.MaxFindings-1:]
		sev := left[0].Severity
		fs = append(fs[:client.MaxFindings-1:client.MaxFindings-1], client.Finding{
			Severity: sev,
			Title:    fmt.Sprintf("%d more concerns are not shown.", len(left)),
			Why:      "This reviewer raised more concerns than fit here. The most serious ones are shown above.",
		})
	}
	return fs, nil
}

// knownFile is the path a finding names if it is one this change has, or ""
// (the finding stays: only the pointer is dropped). Models sometimes copy a
// diff's a/ or b/ prefix.
func knownFile(req client.Request, p string) string {
	p = strings.TrimSpace(p)
	for _, c := range []string{p, strings.TrimPrefix(strings.TrimPrefix(p, "a/"), "b/")} {
		if c == "" {
			continue
		}
		known := false
		for _, f := range req.Files {
			known = known || f.Path == c
		}
		known = known || diffNames(req.Diff, c)
		if known {
			return plain(c, client.MaxPath)
		}
	}
	return ""
}

// diffNames reports whether a header line of the diff names the path.
func diffNames(diff, p string) bool {
	for line := range strings.Lines(diff) {
		line = strings.TrimRight(line, "\r\n")
		for _, h := range []string{"diff ", "--- ", "+++ "} {
			if strings.HasPrefix(line, h) {
				for _, side := range []string{" a/", " b/"} {
					if strings.Contains(line+" ", side+p+" ") {
						return true
					}
				}
			}
		}
		if line == "rename to "+p || line == "rename from "+p {
			return true
		}
	}
	return false
}

// runError is a failed run: the code the hub gets, and fixed words for the
// journal (never a provider's or a model's text, never a credential).
type runError struct {
	code   client.Code
	detail string
}

func (e *runError) Error() string { return string(e.code) + ": " + e.detail }

func fail(c client.Code, detail string) error { return &runError{c, detail} }
func badReply(detail string) error            { return fail(client.CodeBadReply, detail) }

func codeOf(err error) client.Code {
	var re *runError
	if errors.As(err, &re) {
		return re.code
	}
	return client.CodeUnavailable
}

// minCredential is the shortest credential accepted; leakWindow is how much
// of one in a reply gives it away.
const (
	minCredential = 20
	leakWindow    = 16 // more than any public prefix ("sk-ant-oat01-")
)

// leaks reports whether s holds leakWindow characters in a row of secret.
// A model is never shown a credential, so this should never happen; if one
// was ever tricked out of something, it stops here.
func leaks(s, secret string) bool {
	for i := 0; i+leakWindow <= len(secret); i++ {
		if strings.Contains(s, secret[i:i+leakWindow]) {
			return true
		}
	}
	return false
}
