package client

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
)

// DecodeStrict decodes exactly one JSON value into v (a pointer to a
// struct, a slice or a map of them): trailing data, unknown fields, a field
// given twice, a field spelled in another case and a missing field
// (unless it is tagged omitempty) are errors. encoding/json alone lets the
// last three through, and a missing "findings" that decodes to an empty
// list is exactly what must not happen here.
func DecodeStrict(data []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	if err := checkValue(d, reflect.TypeOf(v), 0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing data after the JSON value")
	}
	d = json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	return d.Decode(v)
}

const maxDepth = 32

var unmarshalerType = reflect.TypeOf((*json.Unmarshaler)(nil)).Elem()

// checkValue walks one JSON value next to the type it will be decoded into.
// t is nil where the type does not matter any more.
func checkValue(d *json.Decoder, t reflect.Type, depth int) error {
	if depth > maxDepth {
		return errors.New("JSON nested too deeply")
	}
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t != nil && depth > 0 && (t.Implements(unmarshalerType) || reflect.PointerTo(t).Implements(unmarshalerType)) {
		t = nil // it checks itself
	}
	tok, err := d.Token()
	if err != nil {
		return err
	}
	switch tok {
	case json.Delim('['):
		var elem reflect.Type
		if t != nil && (t.Kind() == reflect.Slice || t.Kind() == reflect.Array) {
			elem = t.Elem()
		}
		for d.More() {
			if err := checkValue(d, elem, depth+1); err != nil {
				return err
			}
		}
		_, err := d.Token()
		return err
	case json.Delim('{'):
		fields, required := map[string]reflect.Type{}, []string{}
		isStruct := t != nil && t.Kind() == reflect.Struct
		if isStruct {
			for i := range t.NumField() {
				name, opts, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
				if name == "" || name == "-" {
					continue
				}
				fields[name] = t.Field(i).Type
				if !strings.Contains(opts, "omitempty") {
					required = append(required, name)
				}
			}
		}
		var elem reflect.Type
		if t != nil && t.Kind() == reflect.Map {
			elem = t.Elem()
		}
		seen := map[string]bool{}
		for d.More() {
			k, err := d.Token()
			if err != nil {
				return err
			}
			key := k.(string) // the decoder gives only strings here
			if seen[key] {
				return errors.New("a field is given twice")
			}
			seen[key] = true
			ft := elem
			if isStruct {
				var ok bool
				if ft, ok = fields[key]; !ok {
					// Never quote it: it may be a model's text.
					return errors.New("an unknown field")
				}
			}
			if err := checkValue(d, ft, depth+1); err != nil {
				return err
			}
		}
		for _, name := range required {
			if !seen[name] {
				return fmt.Errorf("%q is missing", name)
			}
		}
		_, err := d.Token()
		return err
	}
	if tok == nil && t != nil {
		// null: encoding/json would leave the zero value. A nil slice is how
		// a stored failed Outcome says it has no findings.
		if t.Kind() != reflect.Slice {
			return errors.New("null where a value is needed")
		}
	}
	return nil
}
