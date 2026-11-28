package mcp

import "encoding/json"

type Envelope struct {
	JSONRPC  string          `json:"jsonrpc"`
	ID       json.RawMessage `json:"id,omitempty"`
	Method   string          `json:"method"`
	Params   json.RawMessage `json:"params,omitempty"`
	RawBody  []byte          `json:"-"`
	Response *Response       `json:"-"` // validated response classification, nil for requests
	// MetaProtocolVersion is the protocol revision declared in
	// params._meta (stateless dialect), "" when absent or malformed.
	MetaProtocolVersion string `json:"-"`
}

// ResponseEnvelope synthesizes an Envelope for a response body so it can be
// evaluated against server_to_client policy. Responses carry no method or
// params of their own; the envelope borrows both from the inbound request —
// method so method-scoped rules match, params so params-dependent behavior
// (subscription-id tagging, claims matchers) sees the request context. This
// invariant is shared by the JSON response path and the per-frame SSE path;
// keep it here so the two cannot drift.
func ResponseEnvelope(method string, params json.RawMessage, body []byte) *Envelope {
	response, _ := ParseResponse(body)
	return response.Envelope(method, params, body)
}

// Envelope carries a previously validated response into policy evaluation.
// The body may have had UI content stripped; classification is unchanged.
func (r *Response) Envelope(method string, params json.RawMessage, body []byte) *Envelope {
	return &Envelope{JSONRPC: "2.0", Method: method, Params: params, RawBody: body, Response: r}
}

type ToolCallParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

func (e *Envelope) ToolName() string {
	if e.Method != "tools/call" || len(e.Params) == 0 {
		return ""
	}
	var p map[string]json.RawMessage
	if err := json.Unmarshal(e.Params, &p); err != nil {
		return ""
	}
	var name string
	if err := json.Unmarshal(p["name"], &name); err != nil {
		return ""
	}
	return name
}
