package mcp

import "encoding/json"

// SEP-414 documents W3C trace-context propagation over MCP via params._meta
// keys. These are the plain W3C header names, not io.modelcontextprotocol/-
// prefixed keys.
const (
	metaTraceparentKey = "traceparent"
	metaTracestateKey  = "tracestate"
)

// TraceMeta returns the W3C traceparent and tracestate from params._meta
// (SEP-414), or empty strings when absent or unparseable.
func TraceMeta(params json.RawMessage) (traceparent, tracestate string) {
	return metaString(params, metaTraceparentKey), metaString(params, metaTracestateKey)
}

// InjectTraceMeta returns body with params._meta.traceparent (and tracestate,
// when non-empty) set to the given values, creating params and _meta as
// needed. Existing _meta keys are preserved; existing trace keys are
// overwritten — the gateway is the client of the upstream, so its context is
// the correct parent for the upstream's spans. An unparseable body is
// returned unchanged: injection must never break a request the gateway was
// otherwise going to forward.
func InjectTraceMeta(body []byte, traceparent, tracestate string) []byte {
	if traceparent == "" {
		return body
	}
	var env map[string]json.RawMessage
	if err := json.Unmarshal(body, &env); err != nil || env == nil {
		return body
	}
	var params map[string]json.RawMessage
	if raw, ok := env["params"]; ok && len(raw) > 0 {
		if err := json.Unmarshal(raw, &params); err != nil {
			return body // params exists but is not an object; leave untouched
		}
	}
	if params == nil {
		params = map[string]json.RawMessage{}
	}
	var meta map[string]json.RawMessage
	if raw, ok := params["_meta"]; ok && len(raw) > 0 {
		if err := json.Unmarshal(raw, &meta); err != nil {
			return body
		}
	}
	if meta == nil {
		meta = map[string]json.RawMessage{}
	}
	meta[metaTraceparentKey] = mustJSONString(traceparent)
	if tracestate != "" {
		meta[metaTracestateKey] = mustJSONString(tracestate)
	}
	rawMeta, err := json.Marshal(meta)
	if err != nil {
		return body
	}
	params["_meta"] = rawMeta
	rawParams, err := json.Marshal(params)
	if err != nil {
		return body
	}
	env["params"] = rawParams
	out, err := json.Marshal(env)
	if err != nil {
		return body
	}
	return out
}

func mustJSONString(s string) json.RawMessage {
	b, _ := json.Marshal(s)
	return b
}
