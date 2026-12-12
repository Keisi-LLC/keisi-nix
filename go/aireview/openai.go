package aireview

import (
	"context"
	"encoding/json"
	"net/http"

	"keisi.dev/keisi-nix/go/aireview/client"
)

// openai is the Responses API
// (https://developers.openai.com/api/reference/resources/responses/methods/create):
// no tools, store false (nothing is kept for later retrieval), no truncation
// of the input, the answer held to a strict schema, streamed for the same
// reason as the Messages API.
type openai struct {
	api   *api
	model string
}

// openaiMaxTokens covers the reasoning too. Reaching it is status
// incomplete: a bad reply.
const openaiMaxTokens = 64000

func newOpenAI(a api, base, key, model string) *openai {
	a.url = base + "/v1/responses"
	a.header = http.Header{}
	a.header.Set("Authorization", "Bearer "+key)
	return &openai{api: &a, model: model}
}

type openaiRequest struct {
	Model           string            `json:"model"`
	Instructions    string            `json:"instructions"`
	Input           []openaiMessage   `json:"input"`
	MaxOutputTokens int               `json:"max_output_tokens"`
	Store           bool              `json:"store"`
	Stream          bool              `json:"stream"`
	Background      bool              `json:"background"`
	Truncation      string            `json:"truncation"`
	Tools           []struct{}        `json:"tools"`
	ToolChoice      string            `json:"tool_choice"`
	Reasoning       map[string]string `json:"reasoning"`
	Text            openaiText        `json:"text"`
}

type openaiMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type openaiText struct {
	Format openaiFormat `json:"format"`
}

type openaiFormat struct {
	Type   string          `json:"type"`
	Name   string          `json:"name"`
	Strict bool            `json:"strict"`
	Schema json.RawMessage `json:"schema"`
}

func (b *openai) ask(ctx context.Context, p prompt) ([]byte, error) {
	body, err := json.Marshal(openaiRequest{
		Model:           b.model,
		Instructions:    p.system,
		Input:           []openaiMessage{{Role: "user", Content: p.user}},
		MaxOutputTokens: openaiMaxTokens,
		Stream:          true,
		Truncation:      "disabled",
		Tools:           []struct{}{},
		ToolChoice:      "none",
		Reasoning:       map[string]string{"effort": p.effort},
		Text:            openaiText{Format: openaiFormat{Type: "json_schema", Name: p.schemaName, Strict: true, Schema: p.schema}},
	})
	if err != nil {
		return nil, fail(client.CodeUnavailable, "cannot make the request")
	}
	return b.api.stream(ctx, body, readOpenAI)
}

type openaiErr struct {
	Type string `json:"type"`
	Code any    `json:"code"`
}

// openaiEvent: the last event of a stream (response.completed, .incomplete
// or .failed) holds the whole Response object; the ones before are not
// needed.
type openaiEvent struct {
	Type     string    `json:"type"`
	Code     any       `json:"code"`  // of an "error" event
	Error    openaiErr `json:"error"` // the same, in the other shape it comes in
	Response struct {
		Status            string     `json:"status"`
		Error             *openaiErr `json:"error"`
		IncompleteDetails *struct {
			Reason string `json:"reason"`
		} `json:"incomplete_details"`
		Output []struct {
			Type    string `json:"type"`
			Status  string `json:"status"`
			Role    string `json:"role"`
			Phase   string `json:"phase"`
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"output"`
	} `json:"response"`
}

// readOpenAI returns the text of the one finished message of a completed
// response.
func readOpenAI(ev *events) ([]byte, error) {
	for {
		data, err := ev.next()
		if err != nil {
			return nil, err
		}
		var e openaiEvent
		if err := json.Unmarshal(data, &e); err != nil {
			return nil, badReply("an event is not JSON")
		}
		switch e.Type {
		case "error":
			oe := e.Error
			if oe.Code == nil {
				oe.Code = e.Code
			}
			return nil, openaiFailure(oe)
		case "response.failed":
			if e.Response.Error == nil {
				return nil, openaiFailure(openaiErr{})
			}
			return nil, openaiFailure(*e.Response.Error)
		case "response.incomplete":
			if d := e.Response.IncompleteDetails; d != nil && d.Reason == "content_filter" {
				return nil, fail(client.CodeRefused, "the provider's content filter stopped the answer")
			}
			return nil, badReply("the answer was cut short (incomplete)")
		case "response.completed":
		default:
			continue
		}

		r := e.Response
		if r.Status != "completed" || r.Error != nil || r.IncompleteDetails != nil {
			return nil, badReply("the answer is not marked as completed")
		}
		doc, found := "", false
		for _, item := range r.Output {
			switch item.Type {
			case "reasoning":
				continue
			case "message":
			default:
				return nil, badReply("the answer holds something other than a message")
			}
			for _, c := range item.Content {
				if c.Type == "refusal" {
					return nil, fail(client.CodeRefused, "the model declined")
				}
				if item.Phase == "commentary" {
					continue // remarks on the way, not the answer
				}
				if c.Type != "output_text" || found || item.Status != "completed" || item.Role != "assistant" {
					return nil, badReply("the answer is not one finished text")
				}
				doc, found = c.Text, true
			}
		}
		if doc == "" {
			return nil, badReply("the answer is empty")
		}
		return []byte(doc), nil
	}
}

func openaiFailure(e openaiErr) error {
	detail := "the response failed: " + errorWords(e.Type, e.Code)
	switch c, _ := e.Code.(string); c {
	case "insufficient_quota":
		return fail(client.CodeLimit, detail)
	case "rate_limit_exceeded":
		return &retryable{err: fail(client.CodeLimit, detail)}
	case "context_length_exceeded":
		return fail(client.CodeTooLarge, detail)
	case "invalid_api_key":
		return fail(client.CodeAuth, detail)
	case "invalid_prompt", "bio_policy", "misalignment_policy_violation":
		return fail(client.CodeRefused, detail)
	}
	return &retryable{err: fail(client.CodeUnavailable, detail)}
}
