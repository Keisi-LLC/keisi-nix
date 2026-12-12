package aireview

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"keisi.dev/keisi-nix/go/aireview/client"
)

// anthropic is the Messages API (https://platform.claude.com/docs/en/api/messages),
// over net/http like everything in this repository: no dependency to vet or
// vendor, and the transport's limits are ours.
//
// The request has no tools, so there is nothing for the model to call. It
// streams, because a review takes minutes and a silent connection would be
// dropped. The answer is held to the schema by output_config.format.
type anthropic struct {
	api   *api
	model string
}

const (
	anthropicVersion = "2026-10-21"
	// anthropicMaxTokens covers the thinking too, which is always on for the
	// default model. Reaching it is stop_reason max_tokens: a bad reply.
	anthropicMaxTokens = 64000
	// fallbackBeta: with "fallbacks": "default", a request that a safety
	// classifier declines (reviews of security-relevant code now and then
	// trip one) is run again on the model Anthropic recommends, in the same
	// call. https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback
	fallbackBeta = "server-side-fallback-2026-07-01"
)

// hasFallbacks: the models that take fallbacks "default". For others the
// parameter may be an error, so it is left out.
func hasFallbacks(model string) bool {
	switch model {
	case "claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-5", "claude-fable-5-2", "claude-fable-5-1", "claude-fable-5":
		return true
	}
	return false
}

func newAnthropic(a api, base, key, model string) *anthropic {
	a.url = base + "/v1/messages"
	a.header = http.Header{}
	a.header.Set("X-Api-Key", key)
	a.header.Set("Anthropic-Version", anthropicVersion)
	if hasFallbacks(model) {
		a.header.Set("Anthropic-Beta", fallbackBeta)
	}
	return &anthropic{api: &a, model: model}
}

type anthropicRequest struct {
	Model        string             `json:"model"`
	MaxTokens    int                `json:"max_tokens"`
	Stream       bool               `json:"stream"`
	System       string             `json:"system"`
	Messages     []anthropicMessage `json:"messages"`
	Thinking     map[string]string  `json:"thinking"`
	OutputConfig anthropicOutput    `json:"output_config"`
	Fallbacks    string             `json:"fallbacks,omitempty"`
}

type anthropicMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type anthropicOutput struct {
	Effort string          `json:"effort"`
	Format anthropicFormat `json:"format"`
}

type anthropicFormat struct {
	Type   string          `json:"type"`
	Schema json.RawMessage `json:"schema"`
}

func (b *anthropic) ask(ctx context.Context, p prompt) ([]byte, error) {
	r := anthropicRequest{
		Model:     b.model,
		MaxTokens: anthropicMaxTokens,
		Stream:    true,
		System:    p.system,
		Messages:  []anthropicMessage{{Role: "user", Content: p.user}},
		Thinking:  map[string]string{"type": "adaptive"},
		OutputConfig: anthropicOutput{
			Effort: p.effort,
			Format: anthropicFormat{Type: "json_schema", Schema: p.schema},
		},
	}
	if hasFallbacks(b.model) {
		r.Fallbacks = "default"
	}
	body, err := json.Marshal(r)
	if err != nil {
		return nil, fail(client.CodeUnavailable, "cannot make the request")
	}
	return b.api.stream(ctx, body, readAnthropic)
}

// anthropicEvent has the fields of every stream event that matter here. The
// API may add others, so unknown ones are ignored, but never an unknown
// stop reason or kind of block.
type anthropicEvent struct {
	Type         string `json:"type"`
	ContentBlock struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content_block"`
	Delta struct {
		Type       string `json:"type"`
		Text       string `json:"text"`
		StopReason string `json:"stop_reason"`
	} `json:"delta"`
	Error struct {
		Type string `json:"type"`
	} `json:"error"`
}

// readAnthropic reads one message. It returns the text only after a
// stop_reason of end_turn and the message_stop event.
func readAnthropic(ev *events) ([]byte, error) {
	var (
		text    strings.Builder
		stop    string
		started bool
	)
	for {
		data, err := ev.next()
		if err != nil {
			return nil, err
		}
		var e anthropicEvent
		if err := json.Unmarshal(data, &e); err != nil {
			return nil, badReply("an event is not JSON")
		}
		switch e.Type {
		case "message_start":
			if started {
				return nil, badReply("two messages in one answer")
			}
			started = true
		case "content_block_start":
			switch e.ContentBlock.Type {
			case "text":
				text.WriteString(e.ContentBlock.Text)
			case "thinking", "redacted_thinking":
			case "fallback":
				// Another model took over. Before any text that is the whole
				// answer of that model; after some, the answer is in two
				// halves by two models, which is not one we want.
				if text.Len() > 0 {
					return nil, fail(client.CodeRefused, "the model declined in the middle of its answer")
				}
			default:
				return nil, badReply("the answer holds something other than text")
			}
		case "content_block_delta":
			if e.Delta.Type == "text_delta" {
				text.WriteString(e.Delta.Text)
			}
		case "message_delta":
			if e.Delta.StopReason != "" {
				stop = e.Delta.StopReason
			}
		case "message_stop":
			switch stop {
			case "end_turn":
				if !started || text.Len() == 0 {
					return nil, badReply("the answer is empty")
				}
				return []byte(text.String()), nil
			case "refusal":
				return nil, fail(client.CodeRefused, "the model declined")
			case "max_tokens":
				return nil, badReply("the answer was cut short (max_tokens)")
			case "model_context_window_exceeded":
				return nil, fail(client.CodeTooLarge, "over the model's context window")
			}
			return nil, badReply("the answer ended for another reason than being finished")
		case "error":
			detail := "an error in the stream: " + errorWords(e.Error.Type, nil)
			switch e.Error.Type {
			case "authentication_error", "permission_error":
				return nil, fail(client.CodeAuth, detail)
			case "rate_limit_error":
				return nil, &retryable{err: fail(client.CodeLimit, detail)}
			case "billing_error":
				return nil, fail(client.CodeLimit, detail)
			}
			return nil, &retryable{err: fail(client.CodeUnavailable, detail)}
		}
		// content_block_stop, ping, and event types added later.
	}
}
