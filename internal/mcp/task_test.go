package mcp

import "testing"

// Tasks extension (SEP-2663): a server may answer any supported request with
// CreateTaskResult — resultType:"task" plus a taskId. TaskID extracts the
// handle so the proxy can pin follow-up tasks/* calls to the same upstream.
func TestTaskID(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{
			"create task result",
			`{"jsonrpc":"2.0","id":1,"result":{"resultType":"task","taskId":"786512e2-9e0d-44bd-8f29-789f320fe840","status":"working"}}`,
			"786512e2-9e0d-44bd-8f29-789f320fe840",
		},
		{
			"complete result is not a task",
			`{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","content":[]}}`,
			"",
		},
		{
			"taskId without resultType task is ignored",
			`{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","taskId":"sneaky"}}`,
			"",
		},
		{"error response", `{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"boom"}}`, ""},
		{"legacy result", `{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`, ""},
		{"garbage", `not json`, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := TaskID([]byte(c.body)); got != c.want {
				t.Fatalf("TaskID=%q, want %q", got, c.want)
			}
		})
	}
}

// Notifications on a subscriptions/listen stream are tagged with
// _meta["io.modelcontextprotocol/subscriptionId"] (2026-07-28).
func TestMetaSubscriptionID(t *testing.T) {
	cases := []struct {
		name   string
		params string
		want   string
	}{
		{"tagged", `{"uri":"file:///a","_meta":{"io.modelcontextprotocol/subscriptionId":"sub-1"}}`, "sub-1"},
		{"untagged", `{"uri":"file:///a"}`, ""},
		{"empty", ``, ""},
		{"non-string", `{"_meta":{"io.modelcontextprotocol/subscriptionId":7}}`, ""},
		{"garbage", `x`, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := MetaSubscriptionID([]byte(c.params)); got != c.want {
				t.Fatalf("MetaSubscriptionID=%q, want %q", got, c.want)
			}
		})
	}
}

// tasks/get|update|cancel carry the handle as params.taskId.
func TestParamsTaskID(t *testing.T) {
	cases := []struct {
		name   string
		params string
		want   string
	}{
		{"present", `{"taskId":"786512e2-9e0d-44bd-8f29-789f320fe840"}`, "786512e2-9e0d-44bd-8f29-789f320fe840"},
		{"absent", `{"other":"x"}`, ""},
		{"empty params", ``, ""},
		{"non-string taskId", `{"taskId":42}`, ""},
		{"garbage", `nope`, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ParamsTaskID([]byte(c.params)); got != c.want {
				t.Fatalf("ParamsTaskID=%q, want %q", got, c.want)
			}
		})
	}
}
