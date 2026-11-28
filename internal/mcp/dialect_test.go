package mcp

import "testing"

func TestParseExtractsMetaProtocolVersion(t *testing.T) {
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`)
	env, err := Parse(body)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got := env.MetaProtocolVersion; got != "2026-07-28" {
		t.Fatalf("MetaProtocolVersion = %q, want %q", got, "2026-07-28")
	}
}

func TestParseMetaProtocolVersionAbsent(t *testing.T) {
	for name, body := range map[string][]byte{
		"no params":         []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`),
		"no _meta":          []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`),
		"no version key":    []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{}}}`),
		"params not object": []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":[1,2]}`),
	} {
		env, err := Parse(body)
		if err != nil {
			t.Fatalf("%s: Parse: %v", name, err)
		}
		if env.MetaProtocolVersion != "" {
			t.Fatalf("%s: MetaProtocolVersion = %q, want empty", name, env.MetaProtocolVersion)
		}
	}
}

func TestParseMetaProtocolVersionMalformedTolerated(t *testing.T) {
	// A hostile or buggy client putting garbage in _meta must not make the
	// gateway reject the request — _meta is advisory; upstreams own strict
	// validation of their own dialect.
	for name, body := range map[string][]byte{
		"_meta not object":   []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":"nope"}}`),
		"version not string": []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":42}}}`),
	} {
		env, err := Parse(body)
		if err != nil {
			t.Fatalf("%s: Parse: %v", name, err)
		}
		if env.MetaProtocolVersion != "" {
			t.Fatalf("%s: MetaProtocolVersion = %q, want empty", name, env.MetaProtocolVersion)
		}
	}
}

func TestResolveDialect(t *testing.T) {
	cases := []struct {
		name          string
		meta, header  string
		wantVersion   string
		wantStateless bool
	}{
		{"meta wins over header", "2026-07-28", "2025-11-25", "2026-07-28", true},
		{"header fallback", "", "2025-11-25", "2025-11-25", false},
		{"both empty is legacy", "", "", "", false},
		{"stateless revision", "2026-07-28", "", "2026-07-28", true},
		{"legacy revision", "2025-11-25", "", "2025-11-25", false},
		{"older revision", "2025-03-26", "", "2025-03-26", false},
		{"unknown future revision stays legacy semantics", "2027-01-01", "", "2027-01-01", false},
	}
	for _, c := range cases {
		d := ResolveDialect(c.meta, c.header)
		if d.Version != c.wantVersion || d.Stateless != c.wantStateless {
			t.Fatalf("%s: ResolveDialect(%q,%q) = {%q %v}, want {%q %v}",
				c.name, c.meta, c.header, d.Version, d.Stateless, c.wantVersion, c.wantStateless)
		}
	}
}

func TestResultType(t *testing.T) {
	cases := map[string]struct {
		body []byte
		want string
	}{
		"input_required": {[]byte(`{"jsonrpc":"2.0","id":1,"result":{"resultType":"input_required","inputRequests":[{"kind":"elicitation"}]}}`), "input_required"},
		"complete":       {[]byte(`{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","content":[]}}`), "complete"},
		"absent":         {[]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`), ""},
		"error response": {[]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32000}}`), ""},
		"not json":       {[]byte(`nope`), ""},
		"result not obj": {[]byte(`{"jsonrpc":"2.0","id":1,"result":[1]}`), ""},
	}
	for name, c := range cases {
		if got := ResultType(c.body); got != c.want {
			t.Errorf("%s: ResultType = %q, want %q", name, got, c.want)
		}
	}
}

func TestIsResponse(t *testing.T) {
	yes := [][]byte{
		[]byte(`{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete"}}`),
		[]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"x"}}`),
	}
	no := [][]byte{
		[]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}`),      // request
		[]byte(`{"jsonrpc":"2.0","method":"notifications/progress","params":{}}`), // notification
		[]byte(`{"jsonrpc":"1.0","id":1,"result":{}}`),                            // wrong version
		[]byte(`not json`),
		[]byte(`[1,2]`),
	}
	for _, b := range yes {
		if !IsResponse(b) {
			t.Errorf("IsResponse(%s) = false, want true", b)
		}
	}
	for _, b := range no {
		if IsResponse(b) {
			t.Errorf("IsResponse(%s) = true, want false", b)
		}
	}
}
