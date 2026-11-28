package toolindex

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// pagedServer serves tools/list pages keyed by the request cursor ("" = first
// page). It records every request's cursor and Accept header.
type pagedServer struct {
	*httptest.Server
	mu      sync.Mutex
	cursors []string
	accepts []string
}

func newPagedServer(t *testing.T, pages map[string]string) *pagedServer {
	t.Helper()
	ps := &pagedServer{}
	ps.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		raw, _ := io.ReadAll(req.Body)
		var in struct {
			Params struct {
				Cursor string `json:"cursor"`
			} `json:"params"`
		}
		_ = json.Unmarshal(raw, &in)
		ps.mu.Lock()
		ps.cursors = append(ps.cursors, in.Params.Cursor)
		ps.accepts = append(ps.accepts, req.Header.Get("Accept"))
		ps.mu.Unlock()
		body, ok := pages[in.Params.Cursor]
		if !ok {
			http.Error(w, "unknown cursor", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(ps.Close)
	return ps
}

func (ps *pagedServer) hits() int {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return len(ps.cursors)
}

func TestRefresher_FollowsPagination(t *testing.T) {
	ps := newPagedServer(t, map[string]string{
		"":   `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"t1"},{"name":"t2"}],"nextCursor":"c2"}}`,
		"c2": `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"t3"}],"nextCursor":"c3"}}`,
		"c3": `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"t4"}]}}`,
	})

	idx := New()
	r := NewRefresher(idx, []UpstreamSpec{{Name: "paged", URL: ps.URL}}, time.Hour)
	if err := r.RefreshOnce(context.Background()); err != nil {
		t.Fatalf("RefreshOnce: %v", err)
	}
	if idx.Len() != 4 {
		t.Fatalf("idx.Len()=%d, want 4 (all pages indexed)", idx.Len())
	}
	if got := strings.Join(ps.cursors, ","); got != ",c2,c3" {
		t.Fatalf("cursors requested = %q, want \",c2,c3\"", got)
	}
}

func TestRefresher_PaginationMetaCombinesAcrossPages(t *testing.T) {
	ps := newPagedServer(t, map[string]string{
		"":   `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"a"}],"nextCursor":"c2","ttlMs":60000,"cacheScope":"public"}}`,
		"c2": `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"b"}],"nextCursor":"c3","ttlMs":5000,"cacheScope":"public"}}`,
		"c3": `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"c"}],"ttlMs":30000}}`,
	})
	r := NewRefresher(New(), []UpstreamSpec{{Name: "paged", URL: ps.URL}}, time.Hour)
	tools, meta, err := r.fetchOne(context.Background(), UpstreamSpec{Name: "paged", URL: ps.URL})
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 3 {
		t.Fatalf("len(tools)=%d, want 3", len(tools))
	}
	if meta.ttl != 5*time.Second {
		t.Fatalf("meta.ttl=%v, want shortest positive (5s)", meta.ttl)
	}
	if meta.private {
		t.Fatal("meta.private=true, want false")
	}

	// A single private page makes the whole listing private.
	ps2 := newPagedServer(t, map[string]string{
		"":   `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"a"}],"nextCursor":"c2","cacheScope":"public"}}`,
		"c2": `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"b"}],"cacheScope":"private"}}`,
	})
	_, meta, err = r.fetchOne(context.Background(), UpstreamSpec{Name: "p2", URL: ps2.URL})
	if err != nil {
		t.Fatal(err)
	}
	if !meta.private {
		t.Fatal("meta.private=false, want true when any page is private")
	}
}

func TestRefresher_RepeatingCursorTerminatesWithError(t *testing.T) {
	// Page "" points at c1; c1 points at itself.
	ps := newPagedServer(t, map[string]string{
		"":   `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"t1"}],"nextCursor":"c1"}}`,
		"c1": `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"t2"}],"nextCursor":"c1"}}`,
	})
	r := NewRefresher(New(), []UpstreamSpec{{Name: "loop", URL: ps.URL}}, time.Hour)
	_, _, err := r.fetchOne(context.Background(), UpstreamSpec{Name: "loop", URL: ps.URL})
	if err == nil {
		t.Fatal("expected error for repeating cursor, got nil")
	}
	if !strings.Contains(err.Error(), "cursor") {
		t.Fatalf("error %q should mention the cursor", err)
	}
	if n := ps.hits(); n > 3 {
		t.Fatalf("server hit %d times, want <=3 (must not loop)", n)
	}
}

func TestRefresher_PaginationPageCapTerminatesWithError(t *testing.T) {
	// Every request yields a fresh cursor, so only the page cap can stop it.
	var mu sync.Mutex
	n := 0
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		n++
		c := n
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"t%d"}],"nextCursor":"c%d"}}`, c, c)
	}))
	defer s.Close()

	r := NewRefresher(New(), []UpstreamSpec{{Name: "inf", URL: s.URL}}, time.Hour)
	_, _, err := r.fetchOne(context.Background(), UpstreamSpec{Name: "inf", URL: s.URL})
	if err == nil {
		t.Fatal("expected error when page cap is exceeded")
	}
	mu.Lock()
	defer mu.Unlock()
	if n != maxListPages {
		t.Fatalf("server hit %d times, want exactly maxListPages=%d", n, maxListPages)
	}
}

func TestRefresher_SendsStreamableHTTPAcceptHeader(t *testing.T) {
	ps := newPagedServer(t, map[string]string{
		"": `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"t1"}]}}`,
	})
	r := NewRefresher(New(), []UpstreamSpec{{Name: "a", URL: ps.URL}}, time.Hour)
	if err := r.RefreshOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(ps.accepts) == 0 {
		t.Fatal("no request received")
	}
	for _, a := range ps.accepts {
		if a != "application/json, text/event-stream" {
			t.Fatalf("Accept=%q, want %q", a, "application/json, text/event-stream")
		}
	}
}

func TestRefresher_ParsesSSEFramedResponse(t *testing.T) {
	var body = strings.Join([]string{
		": keep-alive comment",
		"event: message",
		`data: {"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info"}}`,
		"",
		"id: 7",
		"event: message",
		// Event data split across two data: lines is joined with "\n".
		`data: {"jsonrpc":"2.0","id":1,`,
		`data: "result":{"tools":[{"name":"sse_a"},{"name":"sse_b"}]}}`,
		"",
		"",
	}, "\r\n")
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		_, _ = w.Write([]byte(body))
	}))
	defer s.Close()

	idx := New()
	r := NewRefresher(idx, []UpstreamSpec{{Name: "sse", URL: s.URL}}, time.Hour)
	if err := r.RefreshOnce(context.Background()); err != nil {
		t.Fatalf("RefreshOnce: %v", err)
	}
	if idx.Len() != 2 {
		t.Fatalf("idx.Len()=%d, want 2", idx.Len())
	}
}

func TestRefresher_SSEWithoutResponseErrors(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"jsonrpc\":\"2.0\",\"method\":\"ping\"}\n\n"))
	}))
	defer s.Close()
	r := NewRefresher(New(), []UpstreamSpec{{Name: "sse", URL: s.URL}}, time.Hour)
	if _, _, err := r.fetchOne(context.Background(), UpstreamSpec{Name: "sse", URL: s.URL}); err == nil {
		t.Fatal("expected error when SSE stream carries no JSON-RPC response")
	}
}

func TestRefresher_SSEReplyReturnsWithoutWaitingForStreamClose(t *testing.T) {
	// The server flushes the response event and then holds the stream open.
	// The refresher must return as soon as the matching event is dispatched,
	// not block on EOF until the client timeout.
	release := make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"s1\"},{\"name\":\"s2\"}]}}\r\n\r\n"))
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-req.Context().Done():
		}
	}))
	t.Cleanup(func() {
		close(release)
		s.Close()
	})

	r := NewRefresher(New(), []UpstreamSpec{{Name: "sse", URL: s.URL}}, time.Hour)
	start := time.Now()
	tools, _, err := r.fetchOne(context.Background(), UpstreamSpec{Name: "sse", URL: s.URL})
	if err != nil {
		t.Fatalf("fetchOne: %v", err)
	}
	if len(tools) != 2 {
		t.Fatalf("len(tools)=%d, want 2", len(tools))
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("fetchOne took %v, want well under the 10s client timeout", d)
	}
}

func TestRefresher_SSESkipsNonMatchingEventsBeforeResponse(t *testing.T) {
	// A notification and a response for another id precede the real response;
	// the stream then stays open.
	release := make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte(strings.Join([]string{
			`data: {"jsonrpc":"2.0","method":"notifications/message"}`,
			"",
			`data: {"jsonrpc":"2.0","id":99,"result":{"tools":[{"name":"wrong"}]}}`,
			"",
			`data: {"jsonrpc":"2.0","id":1,`,
			`data: "result":{"tools":[{"name":"right"}]}}`,
			"",
			"",
		}, "\n")))
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-req.Context().Done():
		}
	}))
	t.Cleanup(func() {
		close(release)
		s.Close()
	})

	r := NewRefresher(New(), []UpstreamSpec{{Name: "sse", URL: s.URL}}, time.Hour)
	tools, _, err := r.fetchOne(context.Background(), UpstreamSpec{Name: "sse", URL: s.URL})
	if err != nil {
		t.Fatalf("fetchOne: %v", err)
	}
	if len(tools) != 1 || tools[0].Name != "right" {
		t.Fatalf("tools=%v, want exactly [right]", tools)
	}
}

func TestRefresher_SSEBodyCapWithoutResponseErrors(t *testing.T) {
	// An endless stream of non-matching events must be cut off at maxListBody
	// with an error rather than read forever.
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		chunk := []byte("data: {\"jsonrpc\":\"2.0\",\"method\":\"ping\"}\n\n")
		for req.Context().Err() == nil {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	defer s.Close()

	r := NewRefresher(New(), []UpstreamSpec{{Name: "sse", URL: s.URL}}, time.Hour)
	_, _, err := r.fetchOne(context.Background(), UpstreamSpec{Name: "sse", URL: s.URL})
	if err == nil {
		t.Fatal("expected error when SSE stream hits the body cap with no response")
	}
	if !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("error %q should say the body cap was exceeded", err)
	}
}

func TestRefresher_AggregateByteBudgetAcrossPagesErrors(t *testing.T) {
	// Each page is ~3 MiB (under the per-page cap) with a fresh cursor, so only
	// the aggregate byte budget can stop the listing.
	var mu sync.Mutex
	n := 0
	pad := strings.Repeat(" ", 3*1024*1024)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		n++
		c := n
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"t%d"}],"nextCursor":"c%d"}}%s`, c, c, pad)
	}))
	defer s.Close()

	r := NewRefresher(New(), []UpstreamSpec{{Name: "fat", URL: s.URL}}, time.Hour)
	_, _, err := r.fetchOne(context.Background(), UpstreamSpec{Name: "fat", URL: s.URL})
	if err == nil {
		t.Fatal("expected error when aggregate byte budget is exceeded")
	}
	if !strings.Contains(err.Error(), "bytes") {
		t.Fatalf("error %q should name the byte budget", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if want := maxListTotalBytes/(3*1024*1024) + 1; n != want {
		t.Fatalf("server hit %d times, want %d (stop at the page that crosses the budget)", n, want)
	}
}

func TestRefresher_AggregateToolCountCapErrors(t *testing.T) {
	// Small pages with fresh cursors; only the tool-count cap can stop it.
	const perPage = 1000
	var mu sync.Mutex
	n := 0
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		n++
		c := n
		mu.Unlock()
		var b strings.Builder
		for i := 0; i < perPage; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `{"name":"t%d_%d"}`, c, i)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[%s],"nextCursor":"c%d"}}`, b.String(), c)
	}))
	defer s.Close()

	r := NewRefresher(New(), []UpstreamSpec{{Name: "many", URL: s.URL}}, time.Hour)
	_, _, err := r.fetchOne(context.Background(), UpstreamSpec{Name: "many", URL: s.URL})
	if err == nil {
		t.Fatal("expected error when tool-count cap is exceeded")
	}
	if !strings.Contains(err.Error(), "tools") {
		t.Fatalf("error %q should name the tool limit", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if want := maxListTools/perPage + 1; n != want {
		t.Fatalf("server hit %d times, want %d (stop at the page that crosses the cap)", n, want)
	}
}
