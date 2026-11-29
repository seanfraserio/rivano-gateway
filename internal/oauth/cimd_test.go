package oauth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCIMD_BlocksLoopbackSSRF(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"client_id":"x","client_name":"internal"}`))
	}))
	defer srv.Close()

	// Default config => SSRF guard ON. srv.URL is on 127.0.0.1, which an
	// attacker-supplied client_id could target; the fetch must be refused at
	// dial time rather than reaching the internal service.
	c := NewCIMDFetcher(CIMDConfig{})
	_, err := c.Fetch(t.Context(), srv.URL)
	if err == nil {
		t.Fatal("Fetch to loopback succeeded; SSRF guard not enforced")
	}
	if !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("error %q does not indicate an SSRF block", err)
	}
}

func TestCIMD_IgnoresAmbientProxy(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://proxy.internal:8080")
	t.Setenv("HTTP_PROXY", "http://proxy.internal:8080")

	client := newCIMDHTTPClient(CIMDConfig{})
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport=%T, want *http.Transport", client.Transport)
	}
	if transport.Proxy != nil {
		t.Fatal("CIMD client must not honor ambient proxies because they bypass the target-address SSRF guard")
	}
}

func TestCIMD_FetchAndCache(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if r.Header.Get("Accept") != "application/json" {
			t.Errorf("missing Accept header: %q", r.Header.Get("Accept"))
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"client_id":"http://%s/cimd.json","client_name":"Claude Desktop","client_uri":"https://claude.ai","logo_uri":"https://claude.ai/logo.png"}`, r.Host)
	}))
	defer srv.Close()
	c := NewCIMDFetcher(CIMDConfig{Timeout: 2 * time.Second, MaxBodyBytes: 64 * 1024, CacheTTL: time.Minute, AllowPrivateTargets: true})
	for i := 0; i < 3; i++ {
		md, err := c.Fetch(t.Context(), srv.URL+"/cimd.json")
		if err != nil {
			t.Fatal(err)
		}
		if md.ClientName != "Claude Desktop" {
			t.Fatalf("name=%q", md.ClientName)
		}
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("expected 1 fetch (cached), got %d", got)
	}
}

func TestCIMD_RejectsHugeBody(t *testing.T) {
	big := bytes.Repeat([]byte("a"), 200*1024) // 200 KiB > 64 KiB cap
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"client_id":"x","client_name":"`))
		w.Write(big)
		w.Write([]byte(`"}`))
	}))
	defer srv.Close()
	c := NewCIMDFetcher(CIMDConfig{MaxBodyBytes: 64 * 1024, AllowPrivateTargets: true})
	_, err := c.Fetch(t.Context(), srv.URL)
	if err == nil {
		t.Fatal("want size error")
	}
	if !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("err=%v", err)
	}
}

func TestCIMD_RejectsBadContentType(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html>not json</html>`))
	}))
	defer srv.Close()
	c := NewCIMDFetcher(CIMDConfig{AllowPrivateTargets: true})
	_, err := c.Fetch(t.Context(), srv.URL)
	if err == nil {
		t.Fatal("want content-type error")
	}
	if !strings.Contains(err.Error(), "content-type") {
		t.Fatalf("err=%v", err)
	}
}

func TestCIMD_RequiresClientID(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"client_name":"unnamed"}`))
	}))
	defer srv.Close()
	c := NewCIMDFetcher(CIMDConfig{AllowPrivateTargets: true})
	_, err := c.Fetch(t.Context(), srv.URL)
	if err == nil {
		t.Fatal("want missing-client_id error")
	}
	if !strings.Contains(err.Error(), "client_id") {
		t.Fatalf("err=%v (should mention client_id)", err)
	}
}

func TestCIMD_RejectsNon200(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(500)
		w.Write([]byte(`{"client_id":"https://x"}`))
	}))
	defer srv.Close()
	c := NewCIMDFetcher(CIMDConfig{AllowPrivateTargets: true})
	_, err := c.Fetch(t.Context(), srv.URL)
	if err == nil {
		t.Fatal("want non-200 error")
	}
	if !strings.Contains(err.Error(), "500") {
		t.Fatalf("err=%v (should mention 500)", err)
	}
}

func TestCIMD_ParallelSameURLFailuresCoalesce(t *testing.T) {
	var hits atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		<-release
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	c := NewCIMDFetcher(CIMDConfig{Timeout: 2 * time.Second, AllowPrivateTargets: true})

	const n = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			_, errs[i] = c.Fetch(context.Background(), srv.URL)
		}(i)
	}
	close(start)

	deadline := time.Now().Add(time.Second)
	for hits.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if hits.Load() == 0 {
		t.Fatal("server never received a request")
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()

	if got := hits.Load(); got != 1 {
		t.Fatalf("parallel same-URL failures should coalesce to 1 server hit, got %d", got)
	}
	for i, err := range errs {
		if err == nil {
			t.Fatalf("caller %d: want fetch error, got nil", i)
		}
	}
}

func TestCIMD_NegativeCacheSuppressesRepeatFailures(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	c := NewCIMDFetcher(CIMDConfig{
		Timeout:             2 * time.Second,
		AllowPrivateTargets: true,
	})

	if _, err := c.Fetch(context.Background(), srv.URL); err == nil {
		t.Fatal("want first fetch error")
	}
	if _, err := c.Fetch(context.Background(), srv.URL); err == nil {
		t.Fatal("want second fetch error from negative cache")
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("repeat failure within negative TTL should produce 1 server hit, got %d", got)
	}
	if got := c.CacheLen(); got != 1 {
		t.Fatalf("negative cache entry should count toward LRU capacity, CacheLen=%d", got)
	}
}

func TestCIMD_NegativeCacheExpires(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	c := NewCIMDFetcher(CIMDConfig{
		Timeout:             2 * time.Second,
		NegativeCacheTTL:    20 * time.Millisecond,
		AllowPrivateTargets: true,
	})
	if _, err := c.Fetch(context.Background(), srv.URL); err == nil {
		t.Fatal("want first fetch error")
	}
	time.Sleep(50 * time.Millisecond)
	if _, err := c.Fetch(context.Background(), srv.URL); err == nil {
		t.Fatal("want second fetch error after negative cache expiry")
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("expired negative entry should be re-fetched, got %d server hits", got)
	}
}

func TestCIMD_AdmissionCapRejectsDistinctOverload(t *testing.T) {
	var hits atomic.Int32
	var inflight atomic.Int32
	var maxInflight atomic.Int32
	entered := make(chan struct{}, 32)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := inflight.Add(1)
		defer inflight.Add(-1)
		for {
			old := maxInflight.Load()
			if n <= old || maxInflight.CompareAndSwap(old, n) {
				break
			}
		}
		hits.Add(1)
		entered <- struct{}{}
		<-release
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	const capN = maxConcurrentCIMDFetches
	const extra = 6
	c := NewCIMDFetcher(CIMDConfig{
		Timeout:             2 * time.Second,
		AllowPrivateTargets: true,
	})

	var returned atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < capN+extra; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := c.Fetch(context.Background(), fmt.Sprintf("%s/%d", srv.URL, i))
			returned.Add(1)
			if err == nil {
				t.Errorf("url %d: want error, got nil", i)
			}
		}(i)
	}

	deadline := time.After(time.Second)
	for i := 0; i < capN; i++ {
		select {
		case <-entered:
		case <-deadline:
			close(release)
			wg.Wait()
			t.Fatal("timed out waiting for admitted fetches to reach the server")
		}
	}

	// Overload must fail open immediately rather than joining an unbounded wait set.
	waitUntil := time.Now().Add(200 * time.Millisecond)
	for int(returned.Load()) < extra && time.Now().Before(waitUntil) {
		time.Sleep(5 * time.Millisecond)
	}

	gotHits := int(hits.Load())
	gotInflight := int(maxInflight.Load())
	gotReturned := int(returned.Load())
	close(release)
	wg.Wait()

	if gotHits > capN {
		t.Fatalf("distinct fetches exceeded admission cap: hits=%d want <= %d", gotHits, capN)
	}
	if gotInflight > capN {
		t.Fatalf("inflight exceeded admission cap: got %d want <= %d", gotInflight, capN)
	}
	if gotReturned != extra {
		t.Fatalf("overload should fail promptly: returned=%d want %d rejected callers", gotReturned, extra)
	}
}

func TestCIMD_RejectsMismatchedClientID(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"client_id":"https://other.example/cimd.json","client_name":"Spoof"}`))
	}))
	defer srv.Close()

	c := NewCIMDFetcher(CIMDConfig{AllowPrivateTargets: true})
	_, err := c.Fetch(t.Context(), srv.URL+"/cimd.json")
	if err == nil {
		t.Fatal("Fetch with mismatched client_id: want error, got nil")
	}
	if !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("err=%v, want mismatch error", err)
	}
}

func TestCIMD_RequiresHTTPSByDefault(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"client_id":"http://%s/cimd.json"}`, r.Host)
	}))
	defer srv.Close()

	c := NewCIMDFetcher(CIMDConfig{})
	for _, raw := range []string{srv.URL + "/cimd.json", "http://example.com/cimd.json", "file:///etc/passwd", "ftp://example.com/cimd.json"} {
		if _, err := c.Fetch(t.Context(), raw); err == nil {
			t.Fatalf("Fetch(%q) with AllowPrivateTargets=false: want scheme error, got nil", raw)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 server hits for non-https URL, got %d", hits.Load())
	}
}

func TestCIMD_OverloadNotCachedAndDoesNotEvict(t *testing.T) {
	var validHits atomic.Int32
	entered := make(chan struct{}, maxConcurrentCIMDFetches)
	release := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/slow/") {
			entered <- struct{}{}
			<-release
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if r.URL.Path == "/valid" {
			validHits.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"client_id":"http://%s%s","client_name":"ok"}`, r.Host, r.URL.Path)
	}))
	defer srv.Close()

	c := NewCIMDFetcher(CIMDConfig{
		Timeout:             2 * time.Second,
		CacheTTL:            time.Minute,
		NegativeCacheTTL:    time.Minute,
		MaxEntries:          1,
		AllowPrivateTargets: true,
	})

	// Seed the 1-slot LRU with /valid.
	if _, err := c.Fetch(t.Context(), srv.URL+"/valid"); err != nil {
		t.Fatalf("seed valid fetch: %v", err)
	}

	// Saturate all fetch slots with blocked /slow/* requests.
	var wg sync.WaitGroup
	for i := 0; i < maxConcurrentCIMDFetches; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _ = c.Fetch(context.Background(), fmt.Sprintf("%s/slow/%d", srv.URL, i))
		}(i)
	}
	for i := 0; i < maxConcurrentCIMDFetches; i++ {
		<-entered
	}

	// Next distinct URL hits overload and must NOT be cached or evict /valid.
	if _, err := c.Fetch(t.Context(), srv.URL+"/overloaded"); !errors.Is(err, errCIMDOverloaded) {
		close(release)
		wg.Wait()
		t.Fatalf("overload fetch err=%v, want errCIMDOverloaded", err)
	}
	if _, err := c.Fetch(t.Context(), srv.URL+"/valid"); err != nil {
		close(release)
		wg.Wait()
		t.Fatalf("valid fetch during overload: %v", err)
	}
	if got := validHits.Load(); got != 1 {
		close(release)
		wg.Wait()
		t.Fatalf("/valid was evicted during overload: hits=%d, want 1", got)
	}

	// Release slow slots; /overloaded must now succeed rather than hitting a cached overload error.
	close(release)
	wg.Wait()

	md, err := c.Fetch(t.Context(), srv.URL+"/overloaded")
	if err != nil {
		t.Fatalf("fetch /overloaded after slots freed: %v", err)
	}
	if md.ClientName != "ok" {
		t.Fatalf("ClientName=%q, want ok", md.ClientName)
	}
}

func TestCIMD_RejectsUserinfoAndFragment(t *testing.T) {
	c := NewCIMDFetcher(CIMDConfig{AllowPrivateTargets: true})
	cases := map[string]struct {
		url     string
		wantSub string
		secret  string
	}{
		"userinfo with password": {
			url:     "https://alice:super-secret@example.com/client.json",
			wantSub: "userinfo",
			secret:  "super-secret",
		},
		"userinfo username only": {
			url:     "https://alice@example.com/client.json",
			wantSub: "userinfo",
		},
		"fragment": {
			url:     "https://example.com/client.json#section",
			wantSub: "fragment",
		},
		"empty fragment hash": {
			url:     "https://example.com/client.json#",
			wantSub: "fragment",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := c.Fetch(t.Context(), tc.url)
			if err == nil {
				t.Fatalf("Fetch(%q) succeeded, want error containing %q", tc.url, tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("err=%v, want substring %q", err, tc.wantSub)
			}
			if tc.secret != "" && strings.Contains(err.Error(), tc.secret) {
				t.Fatalf("err=%v leaked secret %q", err, tc.secret)
			}
		})
	}
}
