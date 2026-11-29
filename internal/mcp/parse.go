package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

func Parse(body []byte) (*Envelope, error) {
	var e Envelope
	if err := json.Unmarshal(body, &e); err != nil {
		return nil, err
	}
	// Struct decoding accepts case-insensitive aliases and last-wins duplicate
	// keys. Reject both before policy can disagree with the forwarded bytes.
	if err := checkProtocolKeys(body, "jsonrpc", "id", "method", "params", "result", "error"); err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return nil, err
	}
	if _, ok := fields["result"]; ok {
		return nil, errors.New("request contains result")
	}
	if _, ok := fields["error"]; ok {
		return nil, errors.New("request contains error")
	}
	if idRaw, ok := fields["id"]; ok {
		if err := validateJSONRPCID(idRaw); err != nil {
			return nil, err
		}
	}
	if params := bytes.TrimSpace(e.Params); len(params) > 0 && params[0] == '{' {
		if err := checkProtocolKeys(params, "name", "arguments", "_meta", "taskId"); err != nil {
			return nil, fmt.Errorf("params: %w", err)
		}
		var paramFields map[string]json.RawMessage
		if err := json.Unmarshal(params, &paramFields); err != nil {
			return nil, fmt.Errorf("params: %w", err)
		}
		if metaRaw, ok := paramFields["_meta"]; ok {
			if meta := bytes.TrimSpace(metaRaw); len(meta) > 0 && meta[0] == '{' {
				if err := checkProtocolKeys(meta,
					"io.modelcontextprotocol/protocolVersion",
					"io.modelcontextprotocol/subscriptionId",
					"traceparent",
					"tracestate",
				); err != nil {
					return nil, fmt.Errorf("params._meta: %w", err)
				}
			}
		}
	}
	if e.JSONRPC != "2.0" {
		return nil, errors.New("jsonrpc version != 2.0")
	}
	if e.Method == "" {
		return nil, errors.New("method required")
	}
	if e.Method == "tools/call" {
		if err := validateToolsCallParams(e.Params); err != nil {
			return nil, err
		}
	}
	e.RawBody = body
	e.MetaProtocolVersion = extractMetaProtocolVersion(e.Params)
	return &e, nil
}

func validateJSONRPCID(raw json.RawMessage) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return errors.New("id must be string or number")
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return errors.New("id must be string or number")
		}
		return nil
	}
	if trimmed[0] == '-' || (trimmed[0] >= '0' && trimmed[0] <= '9') {
		var n json.Number
		if err := json.Unmarshal(trimmed, &n); err != nil {
			return errors.New("id must be string or number")
		}
		return nil
	}
	return errors.New("id must be string or number")
}

func validateToolsCallParams(params json.RawMessage) error {
	if len(params) == 0 {
		return errors.New("tools/call params required")
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(params, &raw); err != nil {
		return fmt.Errorf("tools/call params must be object: %w", err)
	}
	if raw == nil {
		return errors.New("tools/call params must be object")
	}
	nameRaw, ok := raw["name"]
	if !ok {
		return errors.New("tools/call params.name required")
	}
	var name string
	if err := json.Unmarshal(nameRaw, &name); err != nil || name == "" {
		return errors.New("tools/call params.name must be non-empty string")
	}
	if argumentsRaw, ok := raw["arguments"]; ok {
		trimmed := bytes.TrimSpace(argumentsRaw)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			return errors.New("tools/call params.arguments must be object")
		}
	}
	return nil
}

// CheckUniqueKeys validates a raw JSON object that a consumer will interpret
// independently of generic envelope parsing — for example the arguments object
// of a gateway-synthesized tool. It rejects duplicate member names and
// case-aliased spellings of the named keys, so the value the consumer acts on
// is the same unambiguous value policy and the forwarded body carry. Unknown
// keys are allowed (extensions are not traversed).
func CheckUniqueKeys(raw json.RawMessage, keys ...string) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return errors.New("object required")
	}
	return checkProtocolKeys(raw, keys...)
}

// checkProtocolKeys checks one already-valid JSON object. Application payloads
// nested inside arguments and unknown extensions are deliberately not traversed.
func checkProtocolKeys(body []byte, reserved ...string) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	if token, err := dec.Token(); err != nil || token != json.Delim('{') {
		return errors.New("protocol envelope must be object")
	}
	seen := make(map[string]bool)
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			return err
		}
		key := token.(string) // object member names are strings in valid JSON
		if seen[key] {
			return fmt.Errorf("duplicate protocol field %q", key)
		}
		seen[key] = true
		for _, canonical := range reserved {
			if key != canonical && strings.EqualFold(key, canonical) {
				return fmt.Errorf("protocol field %q must be spelled %q", key, canonical)
			}
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return err
		}
	}
	return nil
}
