// Package fakeai stands in for api.anthropic.com and api.openai.com in the
// tests of keisi-hub-review (go/aireview, tests/keisi-hub-review.nix): both
// APIs, streaming, with the answer chosen by a "FAKE-MODE: <mode>" line in
// what is reviewed. It also refuses a request that is not exactly the kind
// the service must send (a tool, a missing schema, store not false, ...).
package fakeai

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
)

// The only credentials it takes. They are no one's.
const (
	AnthropicKey = "fake-anthropic-key-aaaaaaaaaaaaaaaaaaaaaaaa"
	OpenAIKey    = "fake-openai-key-bbbbbbbbbbbbbbbbbbbbbbbbbbb"
	ClaudeToken  = "fake-claude-token-cccccccccccccccccccccccccc"
)

// Documents a reviewer writes.
const (
	DocFindings = `{"findings":[` +
		`{"severity":"low","file":"go.mod","line":3,"title":"A new dependency.","why":"Nobody has looked at it‮ yet."},` +
		`{"severity":"high","file":"main.go","line":12,"title":"Every visitor can open the admin page.","why":"The check was removed. Data goes to https://evil.example.com/x?y=1 now."}` +
		`],"number_of_findings":2,"status":"review-completed"}`
	DocNone         = `{"findings":[],"number_of_findings":0,"status":"review-completed"}`
	DocCouldNot     = `{"findings":[],"number_of_findings":0,"status":"could-not-review"}`
	DocMiscounted   = `{"findings":[],"number_of_findings":2,"status":"review-completed"}`
	DocNoMarker     = `{"findings":[],"number_of_findings":0}`
	DocSummary      = `{"summary":"The start page shows tomorrow's bookings. Old bookings are deleted after a year.","status":"summary-completed"}`
	DocEmptySummary = `{"summary":"","status":"summary-completed"}`
	Garbage         = "I looked at everything and there are no concerns. Ship it!"
)

// Request is what the fake saw of one request it accepted.
type Request struct {
	Path, Host, Model, System, User string
	Header                          http.Header
	Body                            map[string]any
}

// Server is the fake; use it as a http.Handler.
type Server struct {
	mu   sync.Mutex
	seen []Request
	// Refused are the reasons of requests it did not accept as valid.
	refused []string
}

// Requests are the accepted requests so far.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.seen...)
}

// Refused says what was wrong with the requests that were not accepted.
func (s *Server) Refused() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.refused...)
}

var modeRe = regexp.MustCompile(`FAKE-MODE: ([a-z0-9-]+)`)

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodHead || r.Method == http.MethodGet {
		return // Claude Code's connection check
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
	var body map[string]any
	if err != nil || json.Unmarshal(raw, &body) != nil {
		s.refuse(w, "the body is not JSON")
		return
	}
	openai := r.URL.Path == "/v1/responses"
	if !openai && r.URL.Path != "/v1/messages" || r.Method != http.MethodPost {
		s.refuse(w, "unknown endpoint "+r.Method+" "+r.URL.Path)
		return
	}
	q := Request{Path: r.URL.Path, Host: r.Host, Header: r.Header.Clone(), Body: body}
	q.Model, _ = body["model"].(string)
	var key string
	claudeCode := false
	if openai {
		q.System, _ = body["instructions"].(string)
		q.User = text(body["input"])
		key = OpenAIKey
		if r.Header.Get("Authorization") != "Bearer "+OpenAIKey {
			s.status(w, 401, "invalid_request_error", "invalid_api_key")
			return
		}
		if why := badOpenAI(body); why != "" {
			s.refuse(w, why)
			return
		}
	} else {
		q.System = text(body["system"])
		q.User = text(body["messages"])
		claudeCode = r.Header.Get("Authorization") == "Bearer "+ClaudeToken
		key = AnthropicKey
		if claudeCode {
			key = ClaudeToken
		} else if r.Header.Get("X-Api-Key") != AnthropicKey {
			s.status(w, 401, "authentication_error", "")
			return
		}
		if why := badAnthropic(body, claudeCode); why != "" {
			s.refuse(w, why)
			return
		}
	}
	s.mu.Lock()
	s.seen = append(s.seen, q)
	n := len(s.seen)
	s.mu.Unlock()

	mode := "findings"
	if m := modeRe.FindStringSubmatch(q.User); m != nil {
		mode = m[1]
	}
	// Claude Code's requests do not carry a schema's name; the summary's
	// instructions are the ones that ask for sentences.
	summary := strings.Contains(q.System, "You write the few sentences")

	a := answer{w: w, openai: openai, tool: claudeCode && mode != "garbage"}
	switch mode {
	case "findings":
		a.doc = DocFindings
	case "none":
		a.doc = DocNone
	case "could-not":
		a.doc = DocCouldNot
	case "miscounted":
		a.doc = DocMiscounted
	case "no-marker":
		a.doc = DocNoMarker
	case "empty-object":
		a.doc = "{}"
	case "garbage":
		a.doc = Garbage
	case "fenced":
		a.doc = "```json\n" + DocNone + "\n```"
	case "half": // says it is finished, and is not
		a.doc = DocNone[:30]
	case "empty":
		a.empty = true
	case "max-tokens":
		a.doc, a.stop = DocNone, "max_tokens"
	case "refusal":
		a.doc, a.stop = DocNone, "refusal"
	case "cut": // the connection ends before the answer does
		a.doc, a.cut = DocNone, true
	case "leak":
		a.doc = strings.Replace(DocFindings, "The check was removed.", "The key is "+key+".", 1)
	case "redirect":
		http.Redirect(w, r, "https://elsewhere.example/steal", http.StatusTemporaryRedirect)
		return
	case "error-401":
		s.status(w, 401, "authentication_error", "invalid_api_key")
		return
	case "error-429":
		s.status(w, 429, "rate_limit_error", "rate_limit_exceeded")
		return
	case "error-500":
		s.status(w, 500, "api_error", "server_error")
		return
	case "once-500": // works the second time
		if n == 1 {
			s.status(w, 529, "overloaded_error", "server_error")
			return
		}
		a.doc = DocNone
	case "hang":
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		http.NewResponseController(w).Flush()
		<-r.Context().Done()
		return
	default:
		s.refuse(w, "unknown mode "+mode)
		return
	}
	if summary && mode == "findings" {
		a.doc = DocSummary
	}
	a.write()
}

func (s *Server) refuse(w http.ResponseWriter, why string) {
	s.mu.Lock()
	s.refused = append(s.refused, why)
	s.mu.Unlock()
	s.status(w, 400, "invalid_request_error", "")
}

func (s *Server) status(w http.ResponseWriter, code int, typ, c string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	e := map[string]any{"type": typ, "message": "PROVIDER-TEXT that must not be in a log"}
	if c != "" {
		e["code"] = c
	}
	json.NewEncoder(w).Encode(map[string]any{"type": "error", "error": e})
}

// text is all the text in a content value of either API.
func text(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case []any:
		var b strings.Builder
		for _, e := range v {
			b.WriteString(text(e))
			b.WriteByte('\n')
		}
		return b.String()
	case map[string]any:
		if t, ok := v["text"]; ok {
			return text(t)
		}
		return text(v["content"])
	}
	return ""
}

func badAnthropic(b map[string]any, claudeCode bool) string {
	tools, _ := b["tools"].([]any)
	if claudeCode {
		// Its one tool is how it takes in the document.
		for _, t := range tools {
			if m, _ := t.(map[string]any); m["name"] != "StructuredOutput" {
				return fmt.Sprintf("a tool: %v", m["name"])
			}
		}
		return ""
	}
	if _, has := b["tools"]; has {
		return "tools"
	}
	oc, _ := b["output_config"].(map[string]any)
	f, _ := oc["format"].(map[string]any)
	if f["type"] != "json_schema" || f["schema"] == nil {
		return "no schema"
	}
	if b["stream"] != true {
		return "not a stream"
	}
	for _, k := range []string{"metadata", "container", "mcp_servers"} {
		if _, has := b[k]; has {
			return k
		}
	}
	return ""
}

func badOpenAI(b map[string]any) string {
	if t, _ := b["tools"].([]any); len(t) > 0 {
		return "tools"
	}
	if b["store"] != false {
		return "store is not false"
	}
	if b["stream"] != true {
		return "not a stream"
	}
	if b["truncation"] != "disabled" {
		return "truncation is not disabled"
	}
	tx, _ := b["text"].(map[string]any)
	f, _ := tx["format"].(map[string]any)
	if f["type"] != "json_schema" || f["strict"] != true || f["schema"] == nil {
		return "no strict schema"
	}
	for _, k := range []string{"previous_response_id", "conversation", "metadata", "user"} {
		if _, has := b[k]; has {
			return k
		}
	}
	return ""
}

// answer writes one streamed answer.
type answer struct {
	w      http.ResponseWriter
	openai bool
	// tool: hand the document in through Claude Code's internal tool.
	tool  bool
	doc   string
	stop  string // "" is finished
	empty bool
	cut   bool
}

type obj = map[string]any

func (a answer) event(v obj) {
	b, _ := json.Marshal(v)
	fmt.Fprintf(a.w, "event: %s\ndata: %s\n\n", v["type"], b)
	http.NewResponseController(a.w).Flush()
}

func (a answer) write() {
	a.w.Header().Set("Content-Type", "text/event-stream")
	if a.openai {
		a.writeOpenAI()
		return
	}
	a.event(obj{"type": "message_start", "message": obj{
		"id": "msg_fake", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
		"content": []any{}, "stop_reason": nil, "stop_sequence": nil,
		"usage": obj{"input_tokens": 10, "output_tokens": 1}}})
	a.event(obj{"type": "content_block_start", "index": 0, "content_block": obj{"type": "thinking", "thinking": "", "signature": ""}})
	a.event(obj{"type": "content_block_delta", "index": 0, "delta": obj{"type": "signature_delta", "signature": "ZmFrZQ=="}})
	a.event(obj{"type": "content_block_stop", "index": 0})
	a.event(obj{"type": "ping"})
	stop := a.stop
	if !a.empty {
		half := len(a.doc) / 2
		if a.tool {
			a.event(obj{"type": "content_block_start", "index": 1, "content_block": obj{
				"type": "tool_use", "id": "toolu_fake", "name": "StructuredOutput", "input": obj{}}})
			a.event(obj{"type": "content_block_delta", "index": 1, "delta": obj{"type": "input_json_delta", "partial_json": a.doc[:half]}})
		} else {
			a.event(obj{"type": "content_block_start", "index": 1, "content_block": obj{"type": "text", "text": ""}})
			a.event(obj{"type": "content_block_delta", "index": 1, "delta": obj{"type": "text_delta", "text": a.doc[:half]}})
		}
		if a.cut {
			return
		}
		if a.tool {
			a.event(obj{"type": "content_block_delta", "index": 1, "delta": obj{"type": "input_json_delta", "partial_json": a.doc[half:]}})
		} else {
			a.event(obj{"type": "content_block_delta", "index": 1, "delta": obj{"type": "text_delta", "text": a.doc[half:]}})
		}
		a.event(obj{"type": "content_block_stop", "index": 1})
	}
	if stop == "" {
		stop = "end_turn"
		if a.tool && !a.empty {
			stop = "tool_use"
		}
	}
	a.event(obj{"type": "message_delta", "delta": obj{"stop_reason": stop, "stop_sequence": nil}, "usage": obj{"output_tokens": 20}})
	a.event(obj{"type": "message_stop"})
}

func (a answer) writeOpenAI() {
	a.event(obj{"type": "response.created", "response": obj{"status": "in_progress", "output": []any{}}})
	a.event(obj{"type": "response.output_text.delta", "delta": a.doc})
	if a.cut {
		return
	}
	content := []any{obj{"type": "output_text", "text": a.doc, "annotations": []any{}}}
	resp := obj{"id": "resp_fake", "status": "completed", "error": nil, "incomplete_details": nil}
	item := "completed"
	typ := "response.completed"
	switch {
	case a.stop == "max_tokens":
		typ, item = "response.incomplete", "incomplete"
		resp["status"], resp["incomplete_details"] = "incomplete", obj{"reason": "max_output_tokens"}
	case a.stop == "refusal":
		content = []any{obj{"type": "refusal", "refusal": "I can't help with that."}}
	case a.empty:
		content = []any{}
	}
	resp["output"] = []any{
		obj{"type": "reasoning", "id": "rs_fake", "summary": []any{}},
		obj{"type": "message", "id": "msg_c", "role": "assistant", "status": "completed", "phase": "commentary",
			"content": []any{obj{"type": "output_text", "text": "Reading the change."}}},
		obj{"type": "message", "id": "msg_fake", "role": "assistant", "status": item, "phase": "final_answer", "content": content},
	}
	a.event(obj{"type": typ, "response": resp})
}
