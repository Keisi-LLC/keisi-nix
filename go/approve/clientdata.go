package approve

import (
	"bytes"
	"encoding/json"
)

// ClientData holds the members of a clientDataJSON that verification
// checks. A Has* field says whether the member was present.
type ClientData struct {
	Type, Challenge, Origin     string
	HasType, HasChallenge       bool
	HasOrigin                   bool
	CrossOrigin, HasCrossOrigin bool
}

// ParseClientData parses clientDataJSON strictly: exactly one JSON object
// and nothing after it (not even whitespace); `type`, `challenge` and
// `origin`, where present, are strings and `crossOrigin` a boolean, each at
// most once. Other members are allowed (browsers add some) and skipped,
// whatever their value. Member names are matched exactly, case and all
// (unlike json.Unmarshal into a struct, which would take "TYPE" for "type").
// Missing members are not an error here; Verify requires them.
func ParseClientData(data []byte) (ClientData, error) {
	var cd ClientData
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return ClientData{}, ErrClientDataJSON
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return ClientData{}, ErrClientDataJSON
		}
		name, ok := tok.(string)
		if !ok {
			return ClientData{}, ErrClientDataJSON
		}
		var dst *string
		var seen *bool
		switch name {
		case "type":
			dst, seen = &cd.Type, &cd.HasType
		case "challenge":
			dst, seen = &cd.Challenge, &cd.HasChallenge
		case "origin":
			dst, seen = &cd.Origin, &cd.HasOrigin
		case "crossOrigin":
			if cd.HasCrossOrigin {
				return ClientData{}, ErrClientDataDuplicate
			}
			cd.HasCrossOrigin = true
			v, err := dec.Token()
			if err != nil {
				return ClientData{}, ErrClientDataJSON
			}
			b, ok := v.(bool)
			if !ok {
				return ClientData{}, ErrClientDataMember
			}
			cd.CrossOrigin = b
			continue
		default:
			// Any value, skipped (and checked to be well-formed JSON).
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return ClientData{}, ErrClientDataJSON
			}
			continue
		}
		if *seen {
			return ClientData{}, ErrClientDataDuplicate
		}
		*seen = true
		v, err := dec.Token()
		if err != nil {
			return ClientData{}, ErrClientDataJSON
		}
		s, ok := v.(string)
		if !ok {
			return ClientData{}, ErrClientDataMember
		}
		*dst = s
	}
	tok, err = dec.Token()
	if err != nil || tok != json.Delim('}') {
		return ClientData{}, ErrClientDataJSON
	}
	// Nothing after the object: InputOffset is just past the closing brace.
	if dec.InputOffset() != int64(len(data)) {
		return ClientData{}, ErrClientDataJSON
	}
	return cd, nil
}
