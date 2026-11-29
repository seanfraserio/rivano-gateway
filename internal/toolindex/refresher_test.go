package toolindex

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func mockUpstream(t *testing.T, tools []Tool) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			http.Error(w, "wrong path", 404)
			return
		}
		result := map[string]any{"tools": tools}
		resp := map[string]any{"jsonrpc": "2.0", "id": 1, "result": result}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp) //nolint:errcheck
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestRefresher_PullsAllUpstreams(t *testing.T) {
	fs := mockUpstream(t, []Tool{{Name: "fs_read"}, {Name: "fs_write"}})
	git := mockUpstream(t, []Tool{{Name: "git_log"}})
	idx := New()
	r := NewRefresher(idx, []UpstreamSpec{{Name: "fs", URL: fs.URL}, {Name: "git", URL: git.URL}}, time.Hour)
	if err := r.RefreshOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := idx.Len(); got != 3 {
		t.Fatalf("len=%d want 3", got)
	}
}

func TestRefresher_LabelsByUpstream(t *testing.T) {
	fs := mockUpstream(t, []Tool{{Name: "fs_read"}})
	idx := New()
	r := NewRefresher(idx, []UpstreamSpec{{Name: "fs", URL: fs.URL}}, time.Hour)
	if err := r.RefreshOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	hits := idx.Search("fs_read", 1)
	if len(hits) != 1 || hits[0].Upstream != "fs" {
		t.Fatalf("upstream not labeled: %+v", hits)
	}
}

func TestRefresher_PartialFailureSucceeds(t *testing.T) {
	fs := mockUpstream(t, []Tool{{Name: "fs_read"}})
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "kaboom", 500)
	}))
	t.Cleanup(bad.Close)
	idx := New()
	r := NewRefresher(idx, []UpstreamSpec{{Name: "fs", URL: fs.URL}, {Name: "bad", URL: bad.URL}}, time.Hour)
	if err := r.RefreshOnce(t.Context()); err != nil {
		t.Fatalf("partial failure should not error overall: %v", err)
	}
	if idx.Len() != 1 {
		t.Fatalf("len=%d want 1 (only fs survived)", idx.Len())
	}
	s := r.Stats()
	if len(s.LastErrors) != 1 || !strings.Contains(s.LastErrors[0], "bad") {
		t.Fatalf("expected one error mentioning 'bad', got %v", s.LastErrors)
	}
}

func TestRefresher_AllFailErrors(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "kaboom", 500)
	}))
	t.Cleanup(bad.Close)
	idx := New()
	r := NewRefresher(idx, []UpstreamSpec{{Name: "bad", URL: bad.URL}}, time.Hour)
	if err := r.RefreshOnce(t.Context()); err == nil {
		t.Fatal("want error when all upstreams fail")
	}
}

func TestRefresher_DuplicateNamePrefersFirst(t *testing.T) {
	a := mockUpstream(t, []Tool{{Name: "shared", Description: "from a"}})
	b := mockUpstream(t, []Tool{{Name: "shared", Description: "from b"}})
	idx := New()
	r := NewRefresher(idx, []UpstreamSpec{{Name: "a", URL: a.URL}, {Name: "b", URL: b.URL}}, time.Hour)
	if err := r.RefreshOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	hits := idx.Search("", 10)
	if len(hits) != 1 {
		t.Fatalf("want 1 (deduped), got %d", len(hits))
	}
	if hits[0].Description != "from a" {
		t.Fatalf("want 'from a' (first wins), got %q", hits[0].Description)
	}
}

func TestRefresher_StartStopRunsRefreshes(t *testing.T) {
	fs := mockUpstream(t, []Tool{{Name: "fs_read"}})
	idx := New()
	r := NewRefresher(idx, []UpstreamSpec{{Name: "fs", URL: fs.URL}}, 30*time.Millisecond)
	cancel := r.Start(t.Context())
	// wait for at least 2 refreshes
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if r.Stats().Refreshes >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if got := r.Stats().Refreshes; got < 2 {
		t.Fatalf("expected >=2 refreshes, got %d", got)
	}
}

func TestRefresher_StartIsIdempotent(t *testing.T) {
	fs := mockUpstream(t, []Tool{{Name: "fs_read"}})
	idx := New()
	r := NewRefresher(idx, []UpstreamSpec{{Name: "fs", URL: fs.URL}}, time.Hour)
	cancel1 := r.Start(t.Context())
	cancel2 := r.Start(t.Context()) // second call must be a no-op, not a new goroutine
	cancel1()
	cancel2()
	// If a second goroutine were started it would be detected by -race or a
	// goroutine leak, but at minimum we assert both cancel funcs are safe to call.
}

func TestRefresher_Stats(t *testing.T) {
	fs := mockUpstream(t, []Tool{{Name: "fs_read"}, {Name: "fs_write"}})
	idx := New()
	r := NewRefresher(idx, []UpstreamSpec{{Name: "fs", URL: fs.URL}}, time.Hour)
	if err := r.RefreshOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	s := r.Stats()
	if s.Refreshes != 1 {
		t.Fatalf("want Refreshes=1, got %d", s.Refreshes)
	}
	if s.Tools != 2 {
		t.Fatalf("want Tools=2, got %d", s.Tools)
	}
	if s.LastRefresh.IsZero() {
		t.Fatal("LastRefresh should not be zero")
	}
	if len(s.LastErrors) != 0 {
		t.Fatalf("want no errors, got %v", s.LastErrors)
	}
}

func TestRefresher_JSONRPCError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp := map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"error":   map[string]any{"code": -32601, "message": "method not found"},
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp) //nolint:errcheck
	}))
	t.Cleanup(srv.Close)
	idx := New()
	r := NewRefresher(idx, []UpstreamSpec{{Name: "srv", URL: srv.URL}}, time.Hour)
	if err := r.RefreshOnce(t.Context()); err == nil {
		t.Fatal("want error for JSON-RPC error response")
	}
}

func TestRefresher_URLComposition(t *testing.T) {
	// Verify that the refresher POSTs to <URL>/mcp (not /mcp/mcp or missing /mcp)
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		result := map[string]any{"tools": []Tool{{Name: "t1"}}}
		resp := map[string]any{"jsonrpc": "2.0", "id": 1, "result": result}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp) //nolint:errcheck
	}))
	t.Cleanup(srv.Close)
	idx := New()
	r := NewRefresher(idx, []UpstreamSpec{{Name: "srv", URL: srv.URL}}, time.Hour)
	if err := r.RefreshOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/mcp" {
		t.Fatalf("expected POST to /mcp, got %q", gotPath)
	}
}

func TestRefresher_RejectsInvalidJSONRPCAndOversizeNonSSE(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"empty_object", `{}`},
		{"wrong_jsonrpc", `{"jsonrpc":"1.0","id":1,"result":{"tools":[]}}`},
		{"mismatched_id", `{"jsonrpc":"2.0","id":99,"result":{"tools":[]}}`},
		{"missing_result", `{"jsonrpc":"2.0","id":1}`},
		{"oversize_trailing_spaces", `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}` + strings.Repeat(" ", maxListBody)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.body))
			}))
			t.Cleanup(srv.Close)
			idx := New()
			r := NewRefresher(idx, []UpstreamSpec{{Name: "srv", URL: srv.URL}}, time.Hour)
			if err := r.RefreshOnce(t.Context()); err == nil {
				t.Fatalf("case %s: expected error, got nil", tc.name)
			}
		})
	}
}

func TestRefresher_RejectsRedirectsAndSanitizesURLErrors(t *testing.T) {
	t.Run("rejects redirect", func(t *testing.T) {
		hitTarget := false
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hitTarget = true
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(target.Close)

		redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/mcp", http.StatusFound)
		}))
		t.Cleanup(redirector.Close)

		r := NewRefresher(New(), []UpstreamSpec{{Name: "up", URL: redirector.URL}}, time.Hour)
		if err := r.RefreshOnce(t.Context()); err == nil {
			t.Fatal("expected error when upstream redirects")
		}
		if hitTarget {
			t.Fatal("refresher followed HTTP redirect")
		}
	})

	t.Run("redacts credentials in error and stats", func(t *testing.T) {
		// Dead listener so http.Client.Do fails with *url.Error containing the URL.
		dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		deadURL := dead.URL
		dead.Close()

		withCreds := strings.Replace(deadURL, "http://", "http://alice:supersecretpw@", 1) + "?api_key=tokensecret"
		r := NewRefresher(New(), []UpstreamSpec{{Name: "up", URL: withCreds}}, time.Hour)
		err := r.RefreshOnce(t.Context())
		if err == nil {
			t.Fatal("expected error from dead upstream")
		}
		stats := r.Stats()
		check := []string{err.Error()}
		check = append(check, stats.LastErrors...)
		for _, b := range stats.Backoffs {
			check = append(check, b.LastError)
		}
		for _, s := range check {
			for _, secret := range []string{"supersecretpw", "tokensecret"} {
				if strings.Contains(s, secret) {
					t.Errorf("secret %q leaked in %q", secret, s)
				}
			}
		}
	})
}
