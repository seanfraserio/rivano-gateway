package stdiobridge

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func TestBridge_endToEnd(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(body), `"tools/list"`) {
			t.Errorf("upstream got: %s", body)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}` + "\n"))
	}))
	defer upstream.Close()

	in := bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}` + "\n")
	var out bytes.Buffer

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := Run(ctx, in, &out, upstream.URL); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !strings.Contains(out.String(), `"result"`) {
		t.Errorf("out=%s", out.String())
	}
}

func TestRun_OversizeUpstreamResponseAnsweredWithoutPayload(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(make([]byte, 16*1024*1024+10))
	}))
	defer upstream.Close()

	in := bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n")
	var out bytes.Buffer

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := Run(ctx, in, &out, upstream.URL); err != nil {
		t.Fatalf("Run: %v (an oversize response is a per-exchange error, not fatal)", err)
	}
	if out.Len() > 4096 {
		t.Errorf("stdout=%d bytes; oversize response must not be written (no truncated payload)", out.Len())
	}
	if !strings.Contains(out.String(), `"code":-32603`) {
		t.Errorf("client must receive a JSON-RPC error, got %q", out.String())
	}
}

// --- Streamable HTTP compatibility ---

func runBridge(t *testing.T, h http.HandlerFunc, lines ...string) (string, error) {
	t.Helper()
	upstream := httptest.NewServer(h)
	defer upstream.Close()
	in := bytes.NewBufferString(strings.Join(lines, "\n") + "\n")
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := Run(ctx, in, &out, upstream.URL)
	return out.String(), err
}

func TestRun_SendsContentTypeAndAcceptOnEveryPost(t *testing.T) {
	var mu sync.Mutex
	var got []http.Header
	_, err := runBridge(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.Header.Clone())
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}, `{"jsonrpc":"2.0","id":1,"method":"ping"}`, `{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("requests=%d want 2", len(got))
	}
	for i, h := range got {
		if h.Get("Content-Type") != "application/json" {
			t.Errorf("req %d Content-Type=%q", i, h.Get("Content-Type"))
		}
		if h.Get("Accept") != "application/json, text/event-stream" {
			t.Errorf("req %d Accept=%q", i, h.Get("Accept"))
		}
	}
}

func TestRun_SessionAndProtocolVersionPropagation(t *testing.T) {
	var mu sync.Mutex
	var got []http.Header
	out, err := runBridge(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.Header.Clone())
		n := len(got)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			w.Header().Set("Mcp-Session-Id", "sess-1")
			w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{}}}`))
		case 2:
			w.WriteHeader(http.StatusAccepted)
		case 3:
			w.Header().Set("Mcp-Session-Id", "sess-2")
			w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{}}`))
		default:
			w.Write([]byte(`{"jsonrpc":"2.0","id":3,"result":{}}`))
		}
	},
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
	)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(got) != 4 {
		t.Fatalf("requests=%d want 4", len(got))
	}
	if got[0].Get("Mcp-Session-Id") != "" || got[0].Get("MCP-Protocol-Version") != "" {
		t.Errorf("initialize must not carry session/version: %v", got[0])
	}
	for i, want := range []string{"", "sess-1", "sess-1", "sess-2"} {
		if g := got[i].Get("Mcp-Session-Id"); g != want {
			t.Errorf("req %d Mcp-Session-Id=%q want %q", i, g, want)
		}
	}
	for i := 1; i < 4; i++ {
		if g := got[i].Get("MCP-Protocol-Version"); g != "2025-06-18" {
			t.Errorf("req %d MCP-Protocol-Version=%q", i, g)
		}
	}
	if n := strings.Count(out, "\n"); n != 3 {
		t.Errorf("stdout lines=%d want 3 (202 writes nothing): %q", n, out)
	}
}

func TestRun_404WithSessionClearsSessionAndSurfacesError(t *testing.T) {
	var mu sync.Mutex
	var got []http.Header
	out, err := runBridge(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.Header.Clone())
		n := len(got)
		mu.Unlock()
		switch n {
		case 1:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Mcp-Session-Id", "sess-1")
			w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`))
		case 2:
			http.Error(w, "session gone", http.StatusNotFound)
		default:
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"jsonrpc":"2.0","id":3,"result":{}}`))
		}
	},
		`{"jsonrpc":"2.0","id":1,"method":"initialize"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
	)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("requests=%d want 3", len(got))
	}
	if got[1].Get("Mcp-Session-Id") != "sess-1" {
		t.Errorf("req 2 should carry session")
	}
	if got[2].Get("Mcp-Session-Id") != "" {
		t.Errorf("req 3 session=%q; must be cleared after 404", got[2].Get("Mcp-Session-Id"))
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 {
		t.Fatalf("lines=%d: %q", len(lines), out)
	}
	var e struct {
		ID    int `json:"id"`
		Error struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &e); err != nil {
		t.Fatalf("line 2 not JSON: %v: %q", err, lines[1])
	}
	if e.ID != 2 || e.Error.Code != -32603 || !strings.Contains(e.Error.Message, "404") {
		t.Errorf("unexpected error response: %s", lines[1])
	}
	if strings.Contains(out, "session gone") {
		t.Errorf("HTTP error body leaked to stdout: %q", out)
	}
}

func TestRun_JSONBodyCompactedToOneLine(t *testing.T) {
	out, err := runBridge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte("{\n  \"jsonrpc\": \"2.0\",\n  \"id\": 1,\n  \"result\": {\"text\": \"a\\nb\"}\n}\n"))
	}, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	want := `{"jsonrpc":"2.0","id":1,"result":{"text":"a\nb"}}` + "\n"
	if out != want {
		t.Errorf("out=%q want %q", out, want)
	}
}

func TestRun_InvalidJSONBodyAnsweredAndSessionContinues(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	out, err := runBridge(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			w.Write([]byte("<html>not json</html>"))
			return
		}
		w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{}}`))
	},
		`{"jsonrpc":"2.0","id":1,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
	)
	if err != nil {
		t.Fatalf("Run: %v; a malformed upstream body must not end the session", err)
	}
	if calls != 2 {
		t.Fatalf("upstream calls=%d, want 2 (bridge must keep reading stdin)", calls)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines=%d: %q", len(lines), out)
	}
	var e struct {
		ID    int `json:"id"`
		Error struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &e); err != nil {
		t.Fatalf("first line not JSON: %v: %q", err, lines[0])
	}
	if e.ID != 1 || e.Error.Code != -32603 {
		t.Errorf("first line=%s; want id 1 with -32603", lines[0])
	}
	if strings.Contains(out, "not json") {
		t.Errorf("garbage must not reach stdout: %q", out)
	}
	if !strings.Contains(lines[1], `"result"`) {
		t.Errorf("second exchange should succeed, got %q", lines[1])
	}
}

func TestRun_TransportErrorAnsweredAndSessionContinues(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	out, err := runBridge(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		if n == 1 {
			// Kill the connection mid-exchange: the client sees a transport
			// error, the bridge must synthesize a reply and keep going.
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Errorf("response writer is not a Hijacker")
				return
			}
			conn, _, err := hj.Hijack()
			if err != nil {
				t.Errorf("hijack: %v", err)
				return
			}
			conn.Close()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{}}`))
	},
		`{"jsonrpc":"2.0","id":1,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
	)
	if err != nil {
		t.Fatalf("Run: %v; one transport error must not end the session", err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines=%d: %q", len(lines), out)
	}
	if !strings.Contains(lines[0], `"id":1`) || !strings.Contains(lines[0], `"code":-32603`) {
		t.Errorf("first line=%q; want id 1 with -32603", lines[0])
	}
	if !strings.Contains(lines[1], `"result"`) {
		t.Errorf("second exchange should succeed, got %q", lines[1])
	}
}

func TestRun_TransportErrorOnNotificationWritesNothing(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := server.URL
	server.Close()

	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := Run(ctx, bytes.NewBufferString(`{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n"), &out, url)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if out.Len() != 0 {
		t.Errorf("notification must not get a synthesized reply, got %q", out.String())
	}
}

func TestRun_MalformedStdinJSONGetsParseErrorAndContinues(t *testing.T) {
	out, err := runBridge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{}}`))
	},
		`{"jsonrpc":"2.0","id":1,`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
	)
	if err != nil {
		t.Fatalf("Run: %v; malformed stdin must not end the session", err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines=%d: %q", len(lines), out)
	}
	var e struct {
		ID    json.RawMessage `json:"id"`
		Error struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &e); err != nil {
		t.Fatalf("parse-error reply not JSON: %v: %q", err, lines[0])
	}
	if string(e.ID) != "null" || e.Error.Code != -32700 {
		t.Errorf("parse-error reply=%s; want id null with -32700", lines[0])
	}
	if !strings.Contains(lines[1], `"result"`) {
		t.Errorf("second exchange should succeed, got %q", lines[1])
	}
}

// failingWriter fails every write, modeling a closed client pipe.
type failingWriter struct{ err error }

func (w failingWriter) Write(p []byte) (int, error) { return 0, w.err }

func TestRun_StdoutFailureIsFatal(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	defer upstream.Close()

	in := bytes.NewBufferString(
		`{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n" +
			`{"jsonrpc":"2.0","id":2,"method":"ping"}` + "\n" +
			`{"jsonrpc":"2.0","id":3,"method":"ping"}` + "\n")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := Run(ctx, in, failingWriter{err: io.ErrClosedPipe}, upstream.URL)
	if err == nil {
		t.Fatal("expected Run to fail when stdout is unwritable")
	}
	var outErr *outputError
	if !errors.As(err, &outErr) {
		t.Fatalf("err=%v, want an *outputError", err)
	}
	mu.Lock()
	got := calls
	mu.Unlock()
	if got != 1 {
		t.Fatalf("upstream calls=%d; a broken stdout must stop the loop after the first exchange", got)
	}
}

func TestRun_EmptyAndWhitespaceBodiesWriteNothing(t *testing.T) {
	var mu sync.Mutex
	n := 0
	out, err := runBridge(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		c := n
		mu.Unlock()
		if c == 1 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte("  \r\n\n"))
	}, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, `{"jsonrpc":"2.0","method":"notifications/cancelled"}`)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if out != "" {
		t.Errorf("out=%q want empty", out)
	}
}

func TestRun_SSEStreamedAsJSONL(t *testing.T) {
	sse := ": keepalive comment\r\n" +
		"id: 1\r\n" +
		"event: message\r\n" +
		"retry: 100\r\n" +
		"data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"p\":1}}\r\n" +
		"\r\n" +
		"data:{\"jsonrpc\":\"2.0\",\n" +
		"data: \"id\":1,\n" +
		"data: \"result\":{}}\n" +
		"\n"
	out, err := runBridge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Write([]byte(sse))
	}, `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	want := `{"jsonrpc":"2.0","method":"notifications/progress","params":{"p":1}}` + "\n" +
		`{"jsonrpc":"2.0","id":1,"result":{}}` + "\n"
	if out != want {
		t.Errorf("out=%q want %q", out, want)
	}
}

func TestRun_SSEEventsFlushedBeforeStreamEnds(t *testing.T) {
	release := make(chan struct{})
	var releaseOnce sync.Once
	closeRelease := func() { releaseOnce.Do(func() { close(release) }) }
	defer closeRelease() // runs before upstream.Close so a failing test cannot hang the handler
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Write([]byte("data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\"}\n\n"))
		w.(http.Flusher).Flush()
		<-release
		w.Write([]byte("data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n"))
	}))
	defer upstream.Close()

	pr, pw := io.Pipe()
	defer pr.Close()
	first := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		br := bufio.NewReader(pr)
		l, _ := br.ReadString('\n')
		first <- l
		io.Copy(io.Discard, br)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() {
		err := Run(ctx, bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`+"\n"), pw, upstream.URL)
		pw.Close()
		done <- err
	}()
	select {
	case l := <-first:
		if !strings.Contains(l, "notifications/message") {
			t.Errorf("first line=%q", l)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("first SSE event not written before stream ended")
	}
	closeRelease()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}
}

func TestRun_SSEInvalidJSONDataAnsweredAndSessionContinues(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	out, err := runBridge(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		if n == 1 {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Write([]byte("data: not json\n\n"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{}}`))
	},
		`{"jsonrpc":"2.0","id":1,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
	)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines=%d: %q", len(lines), out)
	}
	if !strings.Contains(lines[0], `"id":1`) || !strings.Contains(lines[0], `"code":-32603`) {
		t.Errorf("first line=%q; want id 1 with -32603", lines[0])
	}
	if strings.Contains(out, "not json") {
		t.Errorf("invalid upstream data must not be echoed: %q", out)
	}
}

func TestRun_SSEOversizeStreamAnsweredWithinBound(t *testing.T) {
	out, err := runBridge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		chunk := []byte("data: {\"jsonrpc\":\"2.0\",\"method\":\"x\",\"params\":{\"s\":\"" + strings.Repeat("a", 1<<20) + "\"}}\n\n")
		for i := 0; i < 20; i++ {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	if err != nil {
		t.Fatalf("Run: %v; a size-capped stream is a per-exchange error", err)
	}
	if len(out) > 16*1024*1024+4096 {
		t.Errorf("stdout=%d bytes exceeds bound", len(out))
	}
	if !strings.Contains(out, `"code":-32603`) {
		t.Errorf("client should receive a JSON-RPC error after truncation")
	}
}

func TestRun_HTTPErrorWithIDWritesJSONRPCErrorAndContinues(t *testing.T) {
	var mu sync.Mutex
	n := 0
	out, err := runBridge(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		c := n
		mu.Unlock()
		if c == 1 {
			http.Error(w, `{"secret":"internal detail"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":"b","result":{}}`))
	},
		`{"jsonrpc":"2.0","id":"a","method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":"b","method":"tools/list"}`,
	)
	if err != nil {
		t.Fatalf("Run must not abort on HTTP status: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines=%d: %q", len(lines), out)
	}
	var e struct {
		JSONRPC string `json:"jsonrpc"`
		ID      string `json:"id"`
		Error   struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &e); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if e.JSONRPC != "2.0" || e.ID != "a" || e.Error.Code != -32603 || !strings.Contains(e.Error.Message, "500") {
		t.Errorf("unexpected: %s", lines[0])
	}
	if strings.Contains(out, "internal detail") {
		t.Errorf("error body leaked: %q", out)
	}
}

func TestRun_HTTPErrorWithoutIDWritesNothing(t *testing.T) {
	out, err := runBridge(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "bad", http.StatusBadRequest)
	}, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if out != "" {
		t.Errorf("out=%q want empty", out)
	}
}

func TestRun_TransportErrorAnsweredWithError(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := upstream.URL
	upstream.Close()
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := Run(ctx, bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"ping"}`+"\n"), &out, url)
	if err != nil {
		t.Fatalf("Run: %v; a transport error must be answered, not fatal", err)
	}
	if !strings.Contains(out.String(), `"id":1`) || !strings.Contains(out.String(), `"code":-32603`) {
		t.Fatalf("out=%q; want a JSON-RPC error for id 1", out.String())
	}
	if len(out.String()) > 2048 {
		t.Errorf("error reply=%d bytes; detail must stay short", out.Len())
	}
}

func TestRun_SSEBareCRLineEndings(t *testing.T) {
	sse := ": keepalive comment\r" +
		"id: 1\r" +
		"event: message\r" +
		"data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"p\":1}}\r" +
		"\r" +
		": second comment\r" +
		"data:{\"jsonrpc\":\"2.0\",\r" +
		"data: \"id\":1,\r" +
		"data: \"result\":{}}\r" +
		"\r"
	out, err := runBridge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Write([]byte(sse))
	}, `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	want := `{"jsonrpc":"2.0","method":"notifications/progress","params":{"p":1}}` + "\n" +
		`{"jsonrpc":"2.0","id":1,"result":{}}` + "\n"
	if out != want {
		t.Errorf("out=%q want %q", out, want)
	}
}

func TestRun_RejectsRedirectsAndSanitizesTransportError(t *testing.T) {
	t.Run("rejects redirect", func(t *testing.T) {
		hitTarget := false
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hitTarget = true
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
		}))
		t.Cleanup(target.Close)

		out, err := runBridge(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/mcp", http.StatusFound)
		}, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if hitTarget {
			t.Fatal("stdiobridge followed HTTP redirect")
		}
		if !strings.Contains(out, `"code":-32603`) {
			t.Errorf("out=%q, want synthesized JSON-RPC error", out)
		}
	})

	t.Run("sanitizes credentials in transport error", func(t *testing.T) {
		dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		deadURL := dead.URL
		dead.Close()

		withCreds := strings.Replace(deadURL, "http://", "http://bob:secretpass@", 1) + "?token=secretquery"
		var out bytes.Buffer
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := Run(ctx, bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"ping"}`+"\n"), &out, withCreds); err != nil {
			t.Fatalf("Run: %v", err)
		}
		got := out.String()
		for _, secret := range []string{"secretpass", "secretquery"} {
			if strings.Contains(got, secret) {
				t.Errorf("secret %q leaked to stdio client: %q", secret, got)
			}
		}
	})
}

func TestWriteErrorObject_UTF8SafeTruncation(t *testing.T) {
	// Place a 3-byte rune ('€', 0xE2 0x82 0xAC) spanning byte index 299..301.
	msg := strings.Repeat("a", maxErrorDetailBytes-1) + "€€€"
	var out bytes.Buffer
	b := &bridge{stdout: &out}
	if err := b.writeErrorObject(json.RawMessage("1"), codeInternalError, msg); err != nil {
		t.Fatalf("writeErrorObject: %v", err)
	}
	var env struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(out.Bytes(), &env); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !utf8.ValidString(env.Error.Message) {
		t.Fatalf("truncated message is not valid UTF-8: %q", env.Error.Message)
	}
	if strings.ContainsRune(env.Error.Message, utf8.RuneError) {
		t.Fatalf("truncated message contains U+FFFD replacement rune: %q", env.Error.Message)
	}
	if !strings.HasSuffix(env.Error.Message, "…") {
		t.Fatalf("truncated message missing ellipsis: %q", env.Error.Message)
	}
}

func TestParseRequest_TrimsNullIDWhitespace(t *testing.T) {
	info, ok := parseRequest([]byte(`{"jsonrpc":"2.0","id":  null  ,"method":"ping"}`))
	if !ok {
		t.Fatal("parseRequest returned !ok for valid JSON")
	}
	if info.id != nil {
		t.Errorf("info.id = %q, want nil for whitespace-padded null id", string(info.id))
	}
}
