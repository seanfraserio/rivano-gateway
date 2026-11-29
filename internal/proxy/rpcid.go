package proxy

import (
	"bytes"
	"encoding/json"
	"math/big"

	"github.com/seanfraserio/rivano-gateway/internal/mcp"
)

// Guardrail masks and upstream responses are both untrusted inputs that must
// stay bound to the request the gateway actually governed. These helpers
// enforce that binding in the proxy layer; mcp.ParseResponse is deliberately
// untouched (it feeds dialect detection and task learning, which must keep
// accepting id-less error frames).

// maskedRequestKeepsOperation reports whether a guardrail's masked
// client_to_server body is still the same operation as the original envelope.
// Routing, Mcp-Method/Mcp-Name, audit and later policy all key off the
// original envelope, so the mask may rewrite params/arguments but must keep
// the method, the tools/call tool name and the JSON-RPC id. The mask is
// re-parsed with mcp.Parse — the parser used for the inbound request — so it
// also has to be a request that parse accepts (no duplicate protocol keys, a
// well-formed tools/call, and so on).
func maskedRequestKeepsOperation(orig *mcp.Envelope, masked []byte) bool {
	m, err := mcp.Parse(masked)
	if err != nil {
		return false
	}
	return m.Method == orig.Method &&
		m.ToolName() == orig.ToolName() &&
		sameJSONRPCID(m.ID, orig.ID) &&
		mcp.ParamsTaskID(m.Params) == mcp.ParamsTaskID(orig.Params)
}

// maskedResponseKeepsIdentity reports whether a guardrail's masked
// server_to_client body is still a valid JSON-RPC response carrying the same
// id as the response it replaces.
func maskedResponseKeepsIdentity(origBody, masked []byte) bool {
	if _, err := mcp.ParseResponse(masked); err != nil {
		return false
	}
	return sameJSONRPCID(responseID(masked), responseID(origBody))
}

// responseID extracts the raw top-level "id" of a JSON-RPC body: empty when
// the member is absent or the body is not a JSON object. Callers have already
// validated the body with mcp.ParseResponse, so duplicate or case-aliased id
// keys cannot reach here.
func responseID(body []byte) json.RawMessage {
	var probe struct {
		ID json.RawMessage `json:"id"`
	}
	if json.Unmarshal(body, &probe) != nil {
		return nil
	}
	return probe.ID
}

// responseCorrelates reports whether a validated upstream response answers the
// request whose id is reqID. A response whose id is missing, null, or a
// different value is invalid upstream protocol: forwarding it would leave the
// client's real request pending while handing it someone else's result.
func responseCorrelates(reqID json.RawMessage, respBody []byte) bool {
	respID := responseID(respBody)
	if t := bytes.TrimSpace(respID); len(t) == 0 || bytes.Equal(t, []byte("null")) {
		return false
	}
	return sameJSONRPCID(reqID, respID)
}

// maxNumericIDBytes bounds the numeric ids parsed as exact decimals; anything
// longer is compared as raw bytes, which keeps pathological exponents away
// from the big-number parser.
const maxNumericIDBytes = 64

// sameJSONRPCID compares two JSON-RPC ids semantically. Both absent compares
// equal (notifications); absent vs present does not. Strings are compared by
// decoded value, so "1" equals "1" but a string never equals a number
// (1 vs "1" differ). Numbers are compared as exact decimals, so 1, 1.0 and 1e0
// are one id while 1 and 1.5 are not, with no float64 rounding that could
// merge distinct large ids. null equals only null. Anything that is not a
// valid JSON scalar id compares unequal.
func sameJSONRPCID(a, b json.RawMessage) bool {
	a, b = bytes.TrimSpace(a), bytes.TrimSpace(b)
	if len(a) == 0 || len(b) == 0 {
		return len(a) == 0 && len(b) == 0
	}
	switch {
	case a[0] == '"' || b[0] == '"':
		if a[0] != '"' || b[0] != '"' {
			return false
		}
		var sa, sb string
		if json.Unmarshal(a, &sa) != nil || json.Unmarshal(b, &sb) != nil {
			return false
		}
		return sa == sb
	case bytes.Equal(a, []byte("null")) || bytes.Equal(b, []byte("null")):
		return bytes.Equal(a, b)
	case isNumberStart(a[0]) && isNumberStart(b[0]):
		if bytes.Equal(a, b) {
			return json.Valid(a)
		}
		if len(a) > maxNumericIDBytes || len(b) > maxNumericIDBytes || !json.Valid(a) || !json.Valid(b) {
			return false
		}
		ra, okA := new(big.Rat).SetString(string(a))
		rb, okB := new(big.Rat).SetString(string(b))
		return okA && okB && ra.Cmp(rb) == 0
	}
	return false
}

func isNumberStart(c byte) bool { return c == '-' || (c >= '0' && c <= '9') }
