package mcp

import "encoding/json"

// metaProtocolVersionKey is the reserved _meta key that carries the protocol
// revision on every request under the stateless (2026-07-28) dialect.
const metaProtocolVersionKey = "io.modelcontextprotocol/protocolVersion"

// StatelessRevision is the first spec revision with the stateless redesign:
// no initialize handshake, no Mcp-Session-Id, per-request version in _meta.
const StatelessRevision = "2026-07-28"

// Dialect identifies which spec revision a request speaks. Version is the
// raw revision string ("" when the client declared nothing anywhere).
// Stateless is true only for revisions known to use the stateless wire
// contract — unknown future revisions keep legacy semantics so the gateway
// never guesses at contracts it has not been taught.
type Dialect struct {
	Version   string
	Stateless bool
}

// ResolveDialect combines the per-request _meta declaration with the
// MCP-Protocol-Version HTTP header. _meta wins: under the stateless dialect
// it is the authoritative per-request channel, while the header is the
// legacy negotiation mechanism.
func ResolveDialect(metaVersion, headerVersion string) Dialect {
	v := metaVersion
	if v == "" {
		v = headerVersion
	}
	return Dialect{Version: v, Stateless: v == StatelessRevision}
}

// IsResponse reports whether body is a JSON-RPC 2.0 response (result or
// error, no method). Response frames on SSE streams fail Parse — which
// requires a method — so callers use this to build a synthetic response
// envelope that policy can evaluate.
func IsResponse(body []byte) bool {
	_, err := ParseResponse(body)
	return err == nil
}

// ResultType returns the result.resultType of a JSON-RPC response body
// ("complete" | "input_required" under the 2026-07-28 dialect), or "" when
// absent or unparseable. Error responses and legacy results have no
// resultType. Used by policy to govern MRTR input_required responses, which
// replaced server-initiated elicitation/sampling/roots requests.
func ResultType(body []byte) string {
	resp, err := ParseResponse(body)
	if err != nil {
		return ""
	}
	return resp.ResultType
}

// metaSubscriptionIDKey tags notifications delivered on a
// subscriptions/listen stream with the subscription they belong to.
const metaSubscriptionIDKey = "io.modelcontextprotocol/subscriptionId"

// extractMetaProtocolVersion pulls the protocol revision out of params._meta.
// _meta is advisory: any malformed shape yields "" rather than a parse error,
// because upstreams own strict validation of their own dialect and a
// governing proxy must not reject traffic over metadata it merely observes.
func extractMetaProtocolVersion(params json.RawMessage) string {
	return metaString(params, metaProtocolVersionKey)
}

// MetaSubscriptionID returns the subscription tag from a notification's
// params._meta (subscriptions/listen streams, 2026-07-28), or "" when absent
// or unparseable.
func MetaSubscriptionID(params json.RawMessage) string {
	return metaString(params, metaSubscriptionIDKey)
}

// metaString extracts a string-valued params._meta key, "" on any malformed
// shape — _meta is observed, never validated, by the gateway.
func metaString(params json.RawMessage, key string) string {
	if len(params) == 0 {
		return ""
	}
	var p struct {
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return ""
	}
	raw, ok := p.Meta[key]
	if !ok {
		return ""
	}
	var v string
	if err := json.Unmarshal(raw, &v); err != nil {
		return ""
	}
	return v
}
