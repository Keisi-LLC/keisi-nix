package aireview

import (
	"encoding/json"

	"keisi.dev/keisi-nix/go/aireview/client"
)

// The documents the models must answer with. They are written out, not
// built from maps, because the order of the fields matters: both providers
// write them in the schema's order, so "status" comes last and a reply that
// has it got to the end.
//
// They use only what both providers' strict modes take: every field
// required, no additional ones, no length or number limits (Anthropic's
// takes none: https://platform.claude.com/docs/en/build-with-claude/structured-outputs;
// https://developers.openai.com/api/docs/guides/structured-outputs).
// parseReply checks all of it again, and the limits.

const securitySchema = `{
  "type": "object",
  "properties": {
    "findings": {
      "type": "array",
      "description": "Every concern, most serious first. Empty only if you reviewed the whole change and have none.",
      "items": {
        "type": "object",
        "properties": {
          "severity": {"type": "string", "enum": ["high", "medium", "low"]},
          "file": {"type": "string", "description": "The path of the file, exactly as given. Empty if it is not about one file."},
          "line": {"type": "integer", "description": "The line in the new version of the file. 0 if not known."},
          "title": {"type": "string", "description": "One short plain sentence: what is wrong."},
          "why": {"type": "string", "description": "One or two plain sentences: what could happen, and to whom."}
        },
        "required": ["severity", "file", "line", "title", "why"],
        "additionalProperties": false
      }
    },
    "number_of_findings": {"type": "integer", "description": "How many entries the findings list has."},
    "status": {"type": "string", "enum": ["review-completed", "could-not-review"], "description": "review-completed only if you read the whole change."}
  },
  "required": ["findings", "number_of_findings", "status"],
  "additionalProperties": false
}`

const summarySchema = `{
  "type": "object",
  "properties": {
    "summary": {"type": "string", "description": "One to four plain sentences."},
    "status": {"type": "string", "enum": ["summary-completed", "could-not-summarise"], "description": "summary-completed only if you read the whole change."}
  },
  "required": ["summary", "status"],
  "additionalProperties": false
}`

func schemaFor(k client.Kind) (name string, schema json.RawMessage) {
	if k == client.KindSummary {
		return "release_summary", json.RawMessage(summarySchema)
	}
	return "security_review", json.RawMessage(securitySchema)
}
