package client

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

var (
	base   = strings.Repeat("a", 40)
	commit = strings.Repeat("b", 40)
)

func goodRequest(k Kind) Request {
	return Request{Reviewer: "claude", Kind: k, App: "shop", Base: base, Commit: commit, Diff: "+x\n"}
}

func finding() Finding {
	return Finding{Severity: High, File: "main.go", Line: 3, Title: "A title.", Why: "A reason."}
}

// Nothing but a complete, valid answer is a review, however an Outcome came
// about.
func TestOutcomeNeverAPassByAccident(t *testing.T) {
	long := strings.Repeat("x", MaxWhy+1)
	with := func(f func(*Finding)) Outcome {
		x := finding()
		f(&x)
		return Outcome{Kind: KindSecurity, Code: CodeReviewed, Findings: []Finding{x}}
	}
	many := Outcome{Kind: KindSecurity, Code: CodeReviewed}
	for range MaxFindings + 1 {
		many.Findings = append(many.Findings, finding())
	}
	bad := map[string]Outcome{
		"zero":                    {},
		"kind only":               {Kind: KindSecurity},
		"nil findings":            {Kind: KindSecurity, Code: CodeReviewed},
		"empty list, no code":     {Kind: KindSecurity, Findings: []Finding{}},
		"empty list, no kind":     {Code: CodeReviewed, Findings: []Finding{}},
		"unknown code":            {Kind: KindSecurity, Code: "ok", Findings: []Finding{}},
		"failed with a list":      {Kind: KindSecurity, Code: CodeBadReply, Findings: []Finding{}},
		"summary in a review":     {Kind: KindSecurity, Code: CodeReviewed, Findings: []Finding{}, Summary: "x"},
		"findings in a summary":   {Kind: KindSummary, Code: CodeReviewed, Findings: []Finding{}, Summary: "x"},
		"empty summary":           {Kind: KindSummary, Code: CodeReviewed},
		"blank summary":           {Kind: KindSummary, Code: CodeReviewed, Summary: "  "},
		"summary with a newline":  {Kind: KindSummary, Code: CodeReviewed, Summary: "a\nb"},
		"summary with an address": {Kind: KindSummary, Code: CodeReviewed, Summary: "see https://x"},
		"severity":                with(func(f *Finding) { f.Severity = "none" }),
		"no title":                with(func(f *Finding) { f.Title = "" }),
		"no why":                  with(func(f *Finding) { f.Why = " " }),
		"long why":                with(func(f *Finding) { f.Why = long }),
		"bidi":                    with(func(f *Finding) { f.Title = "a‮b" }),
		"line":                    with(func(f *Finding) { f.Line = -1 }),
		"too many":                many,
	}
	for name, o := range bad {
		if o.Reviewed() || o.NoConcerns() {
			t.Errorf("%s: counts as reviewed", name)
		}
		if NewReply(o).OK {
			t.Errorf("%s: goes out as ok", name)
		}
		// Not through JSON either (a damaged state file). A failure with a
		// nil list is valid, so only what Check refuses must fail.
		if o.Check() != nil {
			b, _ := json.Marshal(o)
			var back Outcome
			if err := json.Unmarshal(b, &back); err == nil {
				t.Errorf("%s: unmarshals", name)
			}
			if back.Reviewed() {
				t.Errorf("%s: reviewed after a round trip", name)
			}
		}
	}
	for _, c := range []Code{CodeUnavailable, CodeRefused, CodeLimit, CodeTooLarge, CodeBadReply, CodeAuth, CodeTimeout, "", CodeReviewed, "x"} {
		o := Failed(KindSecurity, c)
		if o.Reviewed() || o.NoConcerns() || o.Check() != nil {
			t.Errorf("Failed(%q) = %+v", c, o)
		}
	}
}

func TestOutcomeRoundTrip(t *testing.T) {
	for _, o := range []Outcome{
		{Kind: KindSecurity, Code: CodeReviewed, Findings: []Finding{}},
		{Kind: KindSecurity, Code: CodeReviewed, Findings: []Finding{finding()}},
		{Kind: KindSummary, Code: CodeReviewed, Summary: "One thing changed."},
		Failed(KindSecurity, CodeTimeout),
		Failed(KindSummary, CodeLimit),
	} {
		b, err := json.Marshal(o)
		if err != nil {
			t.Fatal(err)
		}
		var back Outcome
		if err := json.Unmarshal(b, &back); err != nil || !reflect.DeepEqual(o, back) {
			t.Errorf("%s -> %+v, %v", b, back, err)
		}
		if back.Reviewed() != (o.Code == CodeReviewed) {
			t.Errorf("%s: Reviewed changed", b)
		}
	}
	if !(Outcome{Kind: KindSecurity, Code: CodeReviewed, Findings: []Finding{}}).NoConcerns() {
		t.Error("an explicit empty review is no concerns")
	}
	var o Outcome
	for _, s := range []string{
		`null`, `{}`, `[]`, `{"kind":"security","code":"reviewed"}`,
		`{"kind":"security","code":"reviewed","findings":null,"summary":""}`,
		`{"kind":"security","code":"reviewed","findings":[],"summary":"","x":1}`,
		`{"kind":"security","code":"bad-reply","code":"reviewed","findings":[],"summary":""}`,
		`{"kind":"security","code":"reviewed","Findings":[],"findings":[],"summary":""}`,
	} {
		err := json.Unmarshal([]byte(s), &o)
		if (err == nil && s != "null") || o.Reviewed() {
			t.Errorf("%s: %+v, %v", s, o, err)
		}
	}
}

func TestDecodeStrict(t *testing.T) {
	type inner struct {
		A int `json:"a"`
	}
	type outer struct {
		L []inner        `json:"l"`
		M map[string]int `json:"m,omitempty"`
		S string         `json:"s"`
	}
	ok := []string{`{"l":[{"a":1}],"s":"x"}`, ` {"s":"","l":[],"m":{"q":1}} `}
	for _, s := range ok {
		var v outer
		if err := DecodeStrict([]byte(s), &v); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	for _, s := range []string{
		``, `x`, `{"l":[]`, `{"l":[]}`, `{"s":"x"}`, `{"l":[{}],"s":""}`, `{"l":[{"a":null}],"s":""}`,
		`{"l":[],"s":""} {}`, `{"l":[],"s":"","s":"y"}`, `{"l":[],"S":""}`, `{"l":[],"s":"","z":0}`,
		`{"l":[],"s":"","m":{"q":1,"q":2}}`, `{"l":[{"a":1,"b":2}],"s":""}`, `null`, `[]`,
		`{"l":` + strings.Repeat("[", 100) + strings.Repeat("]", 100) + `,"s":""}`,
	} {
		var v outer
		if err := DecodeStrict([]byte(s), &v); err == nil {
			t.Errorf("%s: accepted", s)
		}
	}
}

func TestRequestValidate(t *testing.T) {
	if err := goodRequest(KindSecurity).Validate(); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(*Request){
		"reviewer":    func(r *Request) { r.Reviewer = "../x" },
		"kind":        func(r *Request) { r.Kind = "praise" },
		"app":         func(r *Request) { r.App = "a\nb" },
		"base":        func(r *Request) { r.Base = "HEAD" },
		"commit":      func(r *Request) { r.Commit = strings.ToUpper(commit) },
		"same":        func(r *Request) { r.Commit = r.Base },
		"empty diff":  func(r *Request) { r.Diff = " \n" },
		"empty path":  func(r *Request) { r.Files = []File{{}} },
		"many files":  func(r *Request) { r.Files = make([]File, MaxFiles+1) },
		"no reviewer": func(r *Request) { r.Reviewer = "" },
	} {
		r := goodRequest(KindSecurity)
		f(&r)
		if r.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func serve(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(h)
	s.Listener.Close()
	s.Listener = ln
	s.Start()
	t.Cleanup(s.Close)
	return New(sock)
}

// Whatever the service sends, only the two valid answers are a review.
func TestClientRun(t *testing.T) {
	const f = `{"severity":"high","file":"main.go","line":3,"title":"A title.","why":"A reason."}`
	for _, c := range []struct {
		kind   Kind
		status int
		body   string
		want   Code
	}{
		{KindSecurity, 200, `{"ok":true,"findings":[]}`, CodeReviewed},
		{KindSecurity, 200, `{"ok":true,"findings":[` + f + `]}`, CodeReviewed},
		{KindSummary, 200, `{"ok":true,"summary":"Something changed."}`, CodeReviewed},
		{KindSecurity, 200, `{"ok":false,"code":"refused"}`, CodeRefused},
		{KindSecurity, 200, `{"ok":false,"code":"auth"}`, CodeAuth},
		{KindSecurity, 200, `{"ok":false,"code":"limit"}`, CodeLimit},
		{KindSecurity, 200, `{"ok":false,"code":"too-large"}`, CodeTooLarge},

		{KindSecurity, 200, ``, CodeBadReply},
		{KindSecurity, 200, `{}`, CodeBadReply},
		{KindSecurity, 200, `{"ok":true}`, CodeBadReply},
		{KindSecurity, 200, `{"ok":true,"findings":null}`, CodeBadReply},
		{KindSecurity, 200, `{"ok":true,"findings":[`, CodeBadReply},
		{KindSecurity, 200, `{"ok":true,"findings":[]}{}`, CodeBadReply},
		{KindSecurity, 200, `{"ok":true,"findings":[],"note":"x"}`, CodeBadReply},
		{KindSecurity, 200, `{"ok":true,"code":"refused","findings":[]}`, CodeBadReply},
		{KindSecurity, 200, `{"ok":true,"summary":"No concerns."}`, CodeBadReply},
		{KindSecurity, 200, `{"ok":true,"summary":"x","findings":[]}`, CodeBadReply},
		{KindSecurity, 200, `{"ok":true,"findings":[{"severity":"high"}]}`, CodeBadReply},
		{KindSecurity, 200, `{"ok":false,"findings":[]}`, CodeBadReply},
		{KindSecurity, 200, `{"ok":false,"code":"reviewed"}`, CodeBadReply},
		{KindSecurity, 200, `{"ok":false,"code":"refused","findings":[]}`, CodeBadReply},
		{KindSummary, 200, `{"ok":true,"findings":[]}`, CodeBadReply},
		{KindSummary, 200, `{"ok":true,"summary":""}`, CodeBadReply},
		{KindSecurity, 500, `{"ok":true,"findings":[]}`, CodeUnavailable},
		{KindSecurity, 302, `{"ok":true,"findings":[]}`, CodeUnavailable},
	} {
		cl := serve(t, func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			w.Header().Set("Location", "/v1/reviewers")
			w.WriteHeader(c.status)
			io.WriteString(w, c.body)
		})
		o, err := cl.Run(context.Background(), goodRequest(c.kind))
		if o.Code != c.want || (err == nil) != o.Reviewed() || o.Reviewed() != (c.want == CodeReviewed) || o.Check() != nil {
			t.Errorf("%s %d %s: %+v, %v", c.kind, c.status, c.body, o, err)
		}
		if o.NoConcerns() != (c.body == `{"ok":true,"findings":[]}` && c.status == 200 && c.kind == KindSecurity) {
			t.Errorf("%s %d %s: NoConcerns %v", c.kind, c.status, c.body, o.NoConcerns())
		}
	}
}

func TestClientUnreachableAndCancelled(t *testing.T) {
	o, err := New(filepath.Join(t.TempDir(), "none")).Run(context.Background(), goodRequest(KindSecurity))
	if o.Code != CodeUnavailable || err == nil {
		t.Errorf("%+v, %v", o, err)
	}
	gone := make(chan struct{})
	cl := serve(t, func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
		close(gone)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	o, err = cl.Run(ctx, goodRequest(KindSecurity))
	if o.Code != CodeTimeout || err == nil {
		t.Errorf("%+v, %v", o, err)
	}
	select {
	case <-gone:
	case <-time.After(5 * time.Second):
		t.Error("the service did not notice")
	}
	big := goodRequest(KindSecurity)
	big.Diff = strings.Repeat("x", HardInputLimit+1)
	if o, err := cl.Run(context.Background(), big); o.Code != CodeTooLarge || err == nil {
		t.Errorf("%+v, %v", o, err)
	}
	if o, err := cl.Run(context.Background(), Request{}); o.Code != CodeUnavailable || o.Check() != nil || err == nil {
		t.Errorf("%+v, %v", o, err)
	}
}

func TestClientReviewers(t *testing.T) {
	get := func(body string) (Reviewers, error) {
		return serve(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) }).Reviewers(context.Background())
	}
	r, err := get(`{"reviewers":[{"id":"claude","name":"Claude"},{"id":"gpt","name":"GPT"}],"summarizer":"claude"}`)
	if err != nil || len(r.Reviewers) != 2 || r.Summarizer != "claude" || r.Reviewers[1].Name != "GPT" {
		t.Errorf("%+v, %v", r, err)
	}
	for _, s := range []string{
		`{}`, `{"reviewers":[],"summarizer":"claude"}`,
		`{"reviewers":[{"id":"claude","name":"<b>"}],"summarizer":""}`,
		`{"reviewers":[{"id":"a","name":"A"},{"id":"a","name":"B"}],"summarizer":""}`,
	} {
		if r, err := get(s); err == nil {
			t.Errorf("%s: %+v", s, r)
		}
	}
}

func TestFake(t *testing.T) {
	f := &Fake{Answer: func(context.Context, Request) Outcome {
		return Outcome{Code: CodeReviewed, Findings: []Finding{}}
	}}
	if o, err := f.Run(context.Background(), goodRequest(KindSecurity)); err != nil || !o.NoConcerns() {
		t.Errorf("%+v, %v", o, err)
	}
	// The same answer to another question is not one.
	if o, err := f.Run(context.Background(), goodRequest(KindSummary)); err == nil || o.Code != CodeBadReply {
		t.Errorf("%+v, %v", o, err)
	}
	if o, err := (&Fake{}).Run(context.Background(), goodRequest(KindSecurity)); err == nil || o.Reviewed() {
		t.Errorf("%+v, %v", o, err)
	}
	if len(f.Requests()) != 2 {
		t.Error("requests not recorded")
	}
}
