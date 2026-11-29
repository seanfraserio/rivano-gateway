package guardrail

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/config"
)

// verdictHandler decodes the incoming Request, records it in got, and answers
// pass/mask/reject based on the tool name — the table server from the plan.
func verdictHandler(got *Request) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req Request
		_ = json.NewDecoder(r.Body).Decode(&req)
		if got != nil {
			*got = req
		}
		switch req.ToolName {
		case "mask_me":
			fmt.Fprint(w, `{"action":"mask","body":{"jsonrpc":"2.0","id":1,"result":{"content":"[MASKED]"}}}`)
		case "reject_me":
			fmt.Fprint(w, `{"action":"reject","reason":"pii detected"}`)
		default:
			fmt.Fprint(w, `{"action":"pass"}`)
		}
	}
}

func testRequest(tool string) Request {
	return Request{
		Direction: "client_to_server",
		Method:    "tools/call",
		ToolName:  tool,
		Principal: "oauth:sub:alice",
		Body:      json.RawMessage(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}`),
	}
}

func registryFor(t *testing.T, ep config.GuardrailEndpoint) *Registry {
	t.Helper()
	reg, err := NewRegistry([]config.GuardrailEndpoint{ep})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	return reg
}

func TestClient_Check_Verdicts(t *testing.T) {
	var got Request
	srv := httptest.NewServer(verdictHandler(&got))
	defer srv.Close()
	reg := registryFor(t, config.GuardrailEndpoint{Name: "g", URL: srv.URL, Timeout: 2 * time.Second})

	cases := []struct {
		tool       string
		wantAction string
		wantReason string
		wantBody   string // substring
	}{
		{tool: "pass_me", wantAction: "pass"},
		{tool: "mask_me", wantAction: "mask", wantBody: "[MASKED]"},
		{tool: "reject_me", wantAction: "reject", wantReason: "pii detected"},
	}
	for _, tc := range cases {
		t.Run(tc.wantAction, func(t *testing.T) {
			v, ep, err := reg.Check(t.Context(), "g", testRequest(tc.tool))
			if err != nil {
				t.Fatalf("Check: %v", err)
			}
			if v.Action != tc.wantAction {
				t.Errorf("Action=%q, want %q", v.Action, tc.wantAction)
			}
			if v.Reason != tc.wantReason {
				t.Errorf("Reason=%q, want %q", v.Reason, tc.wantReason)
			}
			if tc.wantBody == "" && len(v.Body) != 0 {
				t.Errorf("Body=%s, want empty", v.Body)
			}
			if tc.wantBody != "" && !strings.Contains(string(v.Body), tc.wantBody) {
				t.Errorf("Body=%s, want substring %q", v.Body, tc.wantBody)
			}
			// The endpoint config comes back so the caller can consult the
			// fail posture on error.
			if ep.Name != "g" || ep.EffectiveFailOpen() {
				t.Errorf("endpoint=%+v, want name=g fail-closed", ep)
			}
		})
	}
}

// The webhook receives the full JSON-RPC envelope with the plan's wire
// protocol field names.
func TestClient_Check_WireProtocol(t *testing.T) {
	var got Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("Content-Type=%q, want application/json", ct)
		}
		verdictHandler(&got)(w, r)
	}))
	defer srv.Close()
	reg := registryFor(t, config.GuardrailEndpoint{Name: "g", URL: srv.URL, Timeout: 2 * time.Second})

	want := testRequest("fs_write")
	if _, _, err := reg.Check(t.Context(), "g", want); err != nil {
		t.Fatalf("Check: %v", err)
	}
	if got.Direction != want.Direction || got.Method != want.Method ||
		got.ToolName != want.ToolName || got.Principal != want.Principal {
		t.Errorf("wire request=%+v, want %+v", got, want)
	}
	if !bytes.Equal(got.Body, want.Body) {
		t.Errorf("wire body=%s, want %s", got.Body, want.Body)
	}
}

func TestClient_Check_Errors(t *testing.T) {
	cases := map[string]struct {
		handler http.HandlerFunc
		wantErr string
	}{
		"non-200 status": {
			func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusBadGateway) },
			"unexpected status",
		},
		"malformed JSON": {
			func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"action":`) },
			"decode verdict",
		},
		"unknown action": {
			func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"action":"allow"}`) },
			`unknown verdict action "allow"`,
		},
		"uppercase action rejected": {
			func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"action":"PASS"}`) },
			"unknown verdict action",
		},
		"mask without body": {
			func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"action":"mask"}`) },
			"mask verdict missing body",
		},
		"oversize verdict": {
			func(w http.ResponseWriter, r *http.Request) {
				body := make([]byte, maxVerdictBytes+1)
				copy(body, `{"action":"pass","reason":"`)
				body[len(body)-1] = '}'
				_, _ = w.Write(body)
			},
			"exceeds",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()
			reg := registryFor(t, config.GuardrailEndpoint{Name: "g", URL: srv.URL, Timeout: 2 * time.Second})
			v, ep, err := reg.Check(t.Context(), "g", testRequest("anything"))
			if err == nil {
				t.Fatalf("Check(%s) = %+v, want error", name, v)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err=%v, want substring %q", err, tc.wantErr)
			}
			// The endpoint config is still returned so the caller can apply
			// the endpoint's fail posture to the error.
			if ep.Name != "g" {
				t.Errorf("endpoint=%+v, want name=g returned alongside error", ep)
			}
		})
	}
}

func TestClient_Check_UnknownEndpoint(t *testing.T) {
	reg, err := NewRegistry(nil)
	if err != nil {
		t.Fatalf("NewRegistry(nil): %v", err)
	}
	_, _, err = reg.Check(t.Context(), "nope", testRequest("x"))
	if err == nil {
		t.Fatal("Check with unknown endpoint name: want error")
	}
	if !strings.Contains(err.Error(), "nope") {
		t.Fatalf("err=%v, want endpoint name quoted", err)
	}
}

func TestClient_Check_Timeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		fmt.Fprint(w, `{"action":"pass"}`)
	}))
	defer srv.Close()
	reg := registryFor(t, config.GuardrailEndpoint{Name: "g", URL: srv.URL, Timeout: 50 * time.Millisecond})

	start := time.Now()
	_, _, err := reg.Check(t.Context(), "g", testRequest("slow"))
	if err == nil {
		t.Fatal("Check against slow endpoint: want timeout error")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err=%v, want wrapped context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("Check returned after %s, want bounded by the 50ms timeout", elapsed)
	}
}

func TestClient_Check_CustomHeadersSent(t *testing.T) {
	var gotAuth, gotTeam string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotTeam = r.Header.Get("X-Team")
		fmt.Fprint(w, `{"action":"pass"}`)
	}))
	defer srv.Close()
	reg := registryFor(t, config.GuardrailEndpoint{
		Name:    "g",
		URL:     srv.URL,
		Timeout: 2 * time.Second,
		Headers: map[string]string{"Authorization": "Bearer tok", "X-Team": "sec"},
	})
	if _, _, err := reg.Check(t.Context(), "g", testRequest("x")); err != nil {
		t.Fatalf("Check: %v", err)
	}
	if gotAuth != "Bearer tok" || gotTeam != "sec" {
		t.Errorf("headers=(%q,%q), want (Bearer tok, sec)", gotAuth, gotTeam)
	}
}

// writeCAFile PEM-encodes the TLS test server's certificate so the client can
// trust it via tls.ca_file.
func writeCAFile(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	der := srv.Certificate().Raw
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestClient_Check_TLSWithCAFile(t *testing.T) {
	srv := httptest.NewTLSServer(verdictHandler(nil))
	defer srv.Close()

	// Sanity: without a CA the self-signed cert must be rejected — otherwise
	// the positive case below could pass for the wrong reason.
	plain := registryFor(t, config.GuardrailEndpoint{Name: "g", URL: srv.URL, Timeout: 2 * time.Second})
	if _, _, err := plain.Check(t.Context(), "g", testRequest("x")); err == nil {
		t.Fatal("Check against self-signed server without CAFile: want TLS error")
	}

	reg := registryFor(t, config.GuardrailEndpoint{
		Name:    "g",
		URL:     srv.URL,
		Timeout: 2 * time.Second,
		TLS:     config.GuardrailTLS{Enabled: true, CAFile: writeCAFile(t, srv)},
	})
	v, _, err := reg.Check(t.Context(), "g", testRequest("x"))
	if err != nil {
		t.Fatalf("Check with CAFile: %v", err)
	}
	if v.Action != "pass" {
		t.Fatalf("Action=%q, want pass", v.Action)
	}
}

func TestNewRegistry_SkipVerifyWarnsAndConnects(t *testing.T) {
	// The skip_verify escape hatch must log a loud warning naming the
	// endpoint at construction, mirroring the audit webhook sink.
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	srv := httptest.NewTLSServer(verdictHandler(nil))
	defer srv.Close()
	reg := registryFor(t, config.GuardrailEndpoint{
		Name:    "insecure-ep",
		URL:     srv.URL,
		Timeout: 2 * time.Second,
		TLS:     config.GuardrailTLS{Enabled: true, SkipVerify: true},
	})

	if out := buf.String(); !strings.Contains(out, "skip_verify") || !strings.Contains(out, "insecure-ep") {
		t.Fatalf("warning=%q, want skip_verify warning naming endpoint insecure-ep", out)
	}
	// And it must actually connect despite the self-signed cert.
	if _, _, err := reg.Check(t.Context(), "insecure-ep", testRequest("x")); err != nil {
		t.Fatalf("Check with skip_verify: %v", err)
	}
}

func TestNewRegistry_DefaultsAndEmpty(t *testing.T) {
	// nil/empty input yields a usable Registry with no clients, so the proxy
	// can hold it behind atomic.Pointer without a nil special-case.
	reg, err := NewRegistry(nil)
	if err != nil {
		t.Fatalf("NewRegistry(nil): %v", err)
	}
	if len(reg.clients) != 0 {
		t.Fatalf("clients=%d, want 0", len(reg.clients))
	}

	// A programmatically-built endpoint with no timeout gets the config
	// default, so a zero deadline cannot instantly expire every call.
	reg, err = NewRegistry([]config.GuardrailEndpoint{{Name: "g", URL: "http://127.0.0.1/check"}})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	if got := reg.clients["g"].cfg.Timeout; got != config.DefaultGuardrailTimeout {
		t.Fatalf("Timeout=%s, want default %s", got, config.DefaultGuardrailTimeout)
	}
}

// A per-endpoint client build failure (here: a ca_file that does not exist)
// must surface the endpoint name so the operator can find the bad entry.
func TestNewRegistry_ErrorNamesEndpoint(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-such-ca.pem")
	_, err := NewRegistry([]config.GuardrailEndpoint{{
		Name: "bad-tls",
		URL:  "https://scanner.example.com/check",
		TLS:  config.GuardrailTLS{Enabled: true, CAFile: missing},
	}})
	if err == nil {
		t.Fatal("NewRegistry with nonexistent ca_file: want error")
	}
	if !strings.Contains(err.Error(), "bad-tls") {
		t.Fatalf("err=%v, want endpoint name quoted", err)
	}
}

// The proxy calls Check from many request goroutines against one Registry;
// the immutable-after-construction contract must hold under -race.
func TestClient_Check_Concurrent(t *testing.T) {
	srv := httptest.NewServer(verdictHandler(nil))
	defer srv.Close()
	reg := registryFor(t, config.GuardrailEndpoint{Name: "g", URL: srv.URL, Timeout: 2 * time.Second})

	ctx := t.Context()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, _, err := reg.Check(ctx, "g", testRequest("x"))
			if err != nil {
				t.Errorf("Check: %v", err)
				return
			}
			if v.Action != "pass" {
				t.Errorf("Action=%q, want pass", v.Action)
			}
		}()
	}
	wg.Wait()
}

// --- circuit breaker ---------------------------------------------------------

// failingHandler answers 500 and counts the calls that reached it, so a test can
// assert that short-circuited calls never left the gateway.
func failingHandler(hits *atomic.Int64) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}
}

// freezeClock pins the endpoint's breaker to a caller-controlled instant,
// mirroring the RedisStore flap-window tests (internal/ratelimit/redis_test.go).
func freezeClock(reg *Registry, name string, at *time.Time) {
	b := reg.clients[name].breaker
	b.now = func() time.Time { return *at }
}

func breakerEndpoint(name, url string, threshold int, openFor time.Duration) config.GuardrailEndpoint {
	return config.GuardrailEndpoint{
		Name:    name,
		URL:     url,
		Timeout: 2 * time.Second,
		Breaker: config.GuardrailBreaker{FailureThreshold: &threshold, OpenDuration: openFor},
	}
}

// The point of the breaker: once an endpoint is established as sick, matched
// requests stop paying the callout timeout and stop adding load to it.
func TestBreaker_OpensAfterConsecutiveFailures(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(failingHandler(&hits))
	defer srv.Close()
	reg := registryFor(t, breakerEndpoint("g", srv.URL, 3, 5*time.Second))
	clock := time.Unix(1000, 0)
	freezeClock(reg, "g", &clock)

	for i := 0; i < 3; i++ {
		if _, _, err := reg.Check(t.Context(), "g", testRequest("x")); err == nil {
			t.Fatalf("call %d: want failure from a 500 endpoint", i)
		}
	}
	if got := hits.Load(); got != 3 {
		t.Fatalf("hits=%d before trip, want 3", got)
	}

	// Breaker is now open: the next calls must not reach the endpoint.
	for i := 0; i < 5; i++ {
		_, ep, err := reg.Check(t.Context(), "g", testRequest("x"))
		if !errors.Is(err, ErrBreakerOpen) {
			t.Fatalf("short-circuited call %d: err=%v, want ErrBreakerOpen", i, err)
		}
		// The caller still needs the endpoint config to apply its fail posture.
		if ep.Name != "g" {
			t.Fatalf("short-circuit returned endpoint %q, want the configured one", ep.Name)
		}
	}
	if got := hits.Load(); got != 3 {
		t.Errorf("hits=%d while open, want 3 (no callout while short-circuiting)", got)
	}
}

// A blip below the threshold, or one interrupted by a success, must not open the
// breaker — only a sustained consecutive run counts.
func TestBreaker_SuccessResetsFailureRun(t *testing.T) {
	var fail atomic.Bool
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if fail.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		fmt.Fprint(w, `{"action":"pass"}`)
	}))
	defer srv.Close()
	reg := registryFor(t, breakerEndpoint("g", srv.URL, 3, 5*time.Second))
	clock := time.Unix(1000, 0)
	freezeClock(reg, "g", &clock)

	// Two failures, a success, then two more failures: never 3 in a row.
	for _, want := range []bool{true, true, false, true, true} {
		fail.Store(want)
		_, _, err := reg.Check(t.Context(), "g", testRequest("x"))
		if (err != nil) != want {
			t.Fatalf("fail=%t: err=%v", want, err)
		}
	}
	fail.Store(false)
	if _, _, err := reg.Check(t.Context(), "g", testRequest("x")); err != nil {
		t.Fatalf("breaker opened on an interrupted failure run: %v", err)
	}
	if got := hits.Load(); got != 6 {
		t.Errorf("hits=%d, want 6 (every call reached the endpoint)", got)
	}
}

// After the open window elapses the breaker admits exactly one probe; the rest
// keep short-circuiting so a recovering endpoint sees one request, not a herd.
func TestBreaker_HalfOpenAdmitsOneProbe(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var hits atomic.Int64
	var sick atomic.Bool
	var probe sync.Once
	sick.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if sick.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		// Only the first healthy request — the half-open probe — parks, so the
		// post-recovery call below is not gated on a reader that has gone away.
		probe.Do(func() {
			entered <- struct{}{}
			<-release
		})
		fmt.Fprint(w, `{"action":"pass"}`)
	}))
	defer srv.Close()
	reg := registryFor(t, breakerEndpoint("g", srv.URL, 2, 5*time.Second))
	clock := time.Unix(1000, 0)
	freezeClock(reg, "g", &clock)

	for i := 0; i < 2; i++ {
		if _, _, err := reg.Check(t.Context(), "g", testRequest("x")); err == nil {
			t.Fatalf("call %d: want failure", i)
		}
	}
	clock = clock.Add(5 * time.Second) // open window elapsed → half-open
	sick.Store(false)

	probeErr := make(chan error, 1)
	go func() {
		_, _, err := reg.Check(context.Background(), "g", testRequest("x"))
		probeErr <- err
	}()
	<-entered // the probe is in flight and holding the single slot

	for i := 0; i < 3; i++ {
		if _, _, err := reg.Check(t.Context(), "g", testRequest("x")); !errors.Is(err, ErrBreakerOpen) {
			t.Fatalf("concurrent call %d: err=%v, want ErrBreakerOpen while a probe is in flight", i, err)
		}
	}
	close(release)
	if err := <-probeErr; err != nil {
		t.Fatalf("probe: %v", err)
	}
	if got := hits.Load(); got != 3 {
		t.Errorf("hits=%d, want 3 (2 failures + 1 probe)", got)
	}
	// A successful probe closes the breaker: traffic flows again.
	if _, _, err := reg.Check(t.Context(), "g", testRequest("x")); err != nil {
		t.Errorf("breaker did not close after a successful probe: %v", err)
	}
}

// A failed probe must re-open for a fresh window rather than letting every
// subsequent call through.
func TestBreaker_FailedProbeReopens(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(failingHandler(&hits))
	defer srv.Close()
	reg := registryFor(t, breakerEndpoint("g", srv.URL, 2, 5*time.Second))
	clock := time.Unix(1000, 0)
	freezeClock(reg, "g", &clock)

	for i := 0; i < 2; i++ {
		if _, _, err := reg.Check(t.Context(), "g", testRequest("x")); err == nil {
			t.Fatalf("call %d: want failure", i)
		}
	}
	clock = clock.Add(5 * time.Second)
	if _, _, err := reg.Check(t.Context(), "g", testRequest("x")); errors.Is(err, ErrBreakerOpen) {
		t.Fatal("half-open probe was not admitted")
	}
	if got := hits.Load(); got != 3 {
		t.Fatalf("hits=%d, want 3 (probe reached the endpoint)", got)
	}
	// Probe failed → re-open. Advancing by less than a full window keeps it shut.
	clock = clock.Add(4 * time.Second)
	if _, _, err := reg.Check(t.Context(), "g", testRequest("x")); !errors.Is(err, ErrBreakerOpen) {
		t.Fatalf("err=%v, want ErrBreakerOpen — a failed probe must re-open the window", err)
	}
	if got := hits.Load(); got != 3 {
		t.Errorf("hits=%d after re-open, want 3", got)
	}
}

// failure_threshold: 0 is the documented opt-out; every call must attempt.
func TestBreaker_DisabledByZeroThreshold(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(failingHandler(&hits))
	defer srv.Close()
	reg := registryFor(t, breakerEndpoint("g", srv.URL, 0, 5*time.Second))

	for i := 0; i < 6; i++ {
		if _, _, err := reg.Check(t.Context(), "g", testRequest("x")); errors.Is(err, ErrBreakerOpen) {
			t.Fatalf("call %d short-circuited with the breaker disabled", i)
		}
	}
	if got := hits.Load(); got != 6 {
		t.Errorf("hits=%d, want 6 (breaker disabled)", got)
	}
}

// Client disconnects cancel the caller's context. That is not an endpoint-health
// signal, so a burst of them must not trip a healthy guardrail.
func TestBreaker_CallerCancellationDoesNotTrip(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, `{"action":"pass"}`)
	}))
	defer srv.Close()
	reg := registryFor(t, breakerEndpoint("g", srv.URL, 2, 5*time.Second))

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	for i := 0; i < 4; i++ {
		if _, _, err := reg.Check(canceled, "g", testRequest("x")); err == nil {
			t.Fatalf("call %d: want a context error", i)
		}
	}
	if _, _, err := reg.Check(t.Context(), "g", testRequest("x")); err != nil {
		t.Fatalf("breaker tripped on caller cancellations: %v", err)
	}
	if got := hits.Load(); got != 1 {
		t.Errorf("hits=%d, want 1 (only the live call reached the endpoint)", got)
	}
}

// Omitted breaker config must still produce a working breaker at the documented
// defaults — NewRegistry is also reachable programmatically, without validation.
func TestNewRegistry_BreakerDefaults(t *testing.T) {
	reg := registryFor(t, config.GuardrailEndpoint{Name: "g", URL: "https://example.invalid", Timeout: time.Second})
	b := reg.clients["g"].breaker
	if b.threshold != config.DefaultGuardrailBreakerThreshold {
		t.Errorf("threshold=%d, want %d", b.threshold, config.DefaultGuardrailBreakerThreshold)
	}
	if b.openFor != config.DefaultGuardrailBreakerOpen {
		t.Errorf("openFor=%s, want %s", b.openFor, config.DefaultGuardrailBreakerOpen)
	}
}

// --- connection pooling ------------------------------------------------------

// The default transport caps idle connections per host at 2, which would force a
// fresh TCP+TLS handshake on every further concurrent call to the single host an
// endpoint targets. Both the plain and TLS paths must carry the sized pool.
func TestBuildClient_PoolsIdleConnectionsPerHost(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(verdictHandler(nil))
	defer tlsSrv.Close()
	caFile := writeCAFile(t, tlsSrv)
	cases := []struct {
		name string
		cfg  config.GuardrailEndpoint
	}{
		{name: "plain", cfg: config.GuardrailEndpoint{Name: "g", URL: "http://127.0.0.1:1"}},
		{name: "tls", cfg: config.GuardrailEndpoint{Name: "g", URL: "https://example.invalid",
			TLS: config.GuardrailTLS{Enabled: true, CAFile: caFile}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, err := buildClient(tc.cfg)
			if err != nil {
				t.Fatalf("buildClient: %v", err)
			}
			tr, ok := client.Transport.(*http.Transport)
			if !ok {
				t.Fatalf("Transport=%T, want *http.Transport (an explicit pool, not the shared default)", client.Transport)
			}
			if tr.MaxIdleConnsPerHost != idleConnsPerGuardrail {
				t.Errorf("MaxIdleConnsPerHost=%d, want %d", tr.MaxIdleConnsPerHost, idleConnsPerGuardrail)
			}
			if tr.MaxIdleConns != idleConnsPerGuardrail {
				t.Errorf("MaxIdleConns=%d, want %d", tr.MaxIdleConns, idleConnsPerGuardrail)
			}
			if tr == http.DefaultTransport {
				t.Error("client shares http.DefaultTransport; per-endpoint isolation lost")
			}
		})
	}
}

// --- outbound body cap -------------------------------------------------------

func bodyCapEndpoint(name, url string, max int64) config.GuardrailEndpoint {
	return config.GuardrailEndpoint{
		Name: name, URL: url, Timeout: 2 * time.Second, MaxBodyBytes: &max,
	}
}

func requestWithBody(n int) Request {
	req := testRequest("x")
	// A JSON string of n bytes total, so len(req.Body) is exactly n.
	req.Body = json.RawMessage(`"` + strings.Repeat("a", n-2) + `"`)
	return req
}

// An envelope over the cap must never leave the gateway — not truncated, not
// sent — and must surface as ErrBodyTooLarge so the caller applies fail posture.
func TestCheck_BodyOverCapIsNotSent(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, `{"action":"pass"}`)
	}))
	defer srv.Close()
	reg := registryFor(t, bodyCapEndpoint("g", srv.URL, 128))

	_, ep, err := reg.Check(t.Context(), "g", requestWithBody(129))
	if !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("err=%v, want ErrBodyTooLarge", err)
	}
	if ep.Name != "g" {
		t.Errorf("endpoint=%q, want the configured one so the caller can apply fail posture", ep.Name)
	}
	if got := hits.Load(); got != 0 {
		t.Errorf("hits=%d, want 0 — an oversize envelope must not be shipped off-box", got)
	}
	// The error must name the sizes so an operator can tune max_body_bytes.
	if !strings.Contains(err.Error(), "129") || !strings.Contains(err.Error(), "128") {
		t.Errorf("err=%v, want it to report actual and configured size", err)
	}
}

func TestCheck_BodyAtCapIsSent(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, `{"action":"pass"}`)
	}))
	defer srv.Close()
	reg := registryFor(t, bodyCapEndpoint("g", srv.URL, 128))

	v, _, err := reg.Check(t.Context(), "g", requestWithBody(128))
	if err != nil {
		t.Fatalf("Check at exactly the cap: %v", err)
	}
	if v.Action != "pass" {
		t.Errorf("Action=%q, want pass", v.Action)
	}
	if got := hits.Load(); got != 1 {
		t.Errorf("hits=%d, want 1", got)
	}
}

// max_body_bytes: 0 is the documented opt-out — only the gateway's inbound
// limit applies then.
func TestCheck_BodyCapZeroDisablesCap(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, `{"action":"pass"}`)
	}))
	defer srv.Close()
	reg := registryFor(t, bodyCapEndpoint("g", srv.URL, 0))

	if _, _, err := reg.Check(t.Context(), "g", requestWithBody(4096)); err != nil {
		t.Fatalf("Check with the cap disabled: %v", err)
	}
	if got := hits.Load(); got != 1 {
		t.Errorf("hits=%d, want 1", got)
	}
}

// The cap is about the caller's traffic, not endpoint health: oversize requests
// must not accumulate toward opening the breaker, or a run of big payloads
// would take a healthy endpoint offline for everyone else.
func TestCheck_BodyOverCapDoesNotTripBreaker(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, `{"action":"pass"}`)
	}))
	defer srv.Close()
	threshold, max := 2, int64(128)
	reg := registryFor(t, config.GuardrailEndpoint{
		Name: "g", URL: srv.URL, Timeout: 2 * time.Second, MaxBodyBytes: &max,
		Breaker: config.GuardrailBreaker{FailureThreshold: &threshold, OpenDuration: 5 * time.Second},
	})

	for i := 0; i < 4; i++ {
		if _, _, err := reg.Check(t.Context(), "g", requestWithBody(200)); !errors.Is(err, ErrBodyTooLarge) {
			t.Fatalf("call %d: err=%v, want ErrBodyTooLarge", i, err)
		}
	}
	if _, _, err := reg.Check(t.Context(), "g", requestWithBody(64)); err != nil {
		t.Fatalf("breaker tripped on oversize requests: %v", err)
	}
	if got := hits.Load(); got != 1 {
		t.Errorf("hits=%d, want 1 (only the in-cap call was sent)", got)
	}
}

// Omitted max_body_bytes must apply the documented default, including for
// registries built programmatically (no config validation involved).
func TestNewRegistry_BodyCapDefault(t *testing.T) {
	reg := registryFor(t, config.GuardrailEndpoint{Name: "g", URL: "https://example.invalid", Timeout: time.Second})
	if got := reg.clients["g"].cfg.EffectiveMaxBodyBytes(); got != config.DefaultGuardrailMaxBody {
		t.Errorf("max_body_bytes=%d, want %d", got, config.DefaultGuardrailMaxBody)
	}
}

// ShouldFailOpen is the fail-posture decision point: an envelope fault must be
// denied even when the endpoint is configured fail-open, because the endpoint
// never saw the request (an availability posture for an outage must not become
// a caller-controlled inspection bypass).
func TestShouldFailOpen(t *testing.T) {
	failOpen := true
	failClosed := false
	open := config.GuardrailEndpoint{Name: "open", FailOpen: &failOpen}
	closed := config.GuardrailEndpoint{Name: "closed", FailOpen: &failClosed}
	bodyFault := fmt.Errorf("guardrail %q: %w (%d > %d bytes)", "open", ErrBodyTooLarge, 2048, 1024)

	tests := []struct {
		name     string
		ep       config.GuardrailEndpoint
		err      error
		wantOpen bool
	}{
		{"nil error (a verdict to apply)", open, nil, false},
		{"transport error, fail_open", open, errors.New("dial tcp: connection refused"), true},
		{"transport error, fail_closed", closed, errors.New("dial tcp: connection refused"), false},
		{"breaker open, fail_open", open, fmt.Errorf("guardrail %q: %w", "open", ErrBreakerOpen), true},
		{"oversize envelope, fail_open", open, bodyFault, false},
		{"oversize envelope, fail_closed", closed, bodyFault, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ShouldFailOpen(tc.ep, tc.err); got != tc.wantOpen {
				t.Fatalf("ShouldFailOpen=%v, want %v", got, tc.wantOpen)
			}
		})
	}
	if !IsEnvelopeFault(bodyFault) {
		t.Error("IsEnvelopeFault(wrapped ErrBodyTooLarge)=false, want true")
	}
	if IsEnvelopeFault(errors.New("dial tcp: connection refused")) {
		t.Error("IsEnvelopeFault(transport error)=true, want false")
	}
}

func TestRegistry_Check_NilReceiver(t *testing.T) {
	var reg *Registry
	v, ep, err := reg.Check(t.Context(), "g", testRequest("x"))
	if err == nil {
		t.Fatal("nil Registry.Check: want error, got nil")
	}
	if !strings.Contains(err.Error(), "nil") {
		t.Errorf("err=%v, want mention of nil", err)
	}
	if v.Action != "" || ep.Name != "" {
		t.Errorf("got (%+v, %+v), want zero values", v, ep)
	}
}

func TestBreaker_HalfOpenProbeGenerationRace(t *testing.T) {
	now := time.Date(2026, 7, 8, 12, 0, 0, 0, time.UTC)
	threshold := 2
	b := newBreaker(config.GuardrailEndpoint{
		Name: "g",
		Breaker: config.GuardrailBreaker{
			FailureThreshold: &threshold,
			OpenDuration:     5 * time.Second,
		},
	})
	b.now = func() time.Time { return now }

	// Admit three concurrent calls while closed (gen=0, isProbe=false).
	ok1, gen1, probe1 := b.allow()
	ok2, gen2, probe2 := b.allow()
	ok3, gen3, probe3 := b.allow()
	if !ok1 || !ok2 || !ok3 || probe1 || probe2 || probe3 {
		t.Fatalf("expected closed calls allowed without probe: (%v,%v) (%v,%v) (%v,%v)", ok1, probe1, ok2, probe2, ok3, probe3)
	}

	// Two failures trip the breaker.
	b.recordFailure(gen1, probe1, errors.New("fail 1"))
	b.recordFailure(gen2, probe2, errors.New("fail 2"))

	// Advance past openFor and admit the single half-open probe.
	now = now.Add(6 * time.Second)
	okProbe, genProbe, isProbe := b.allow()
	if !okProbe || !isProbe {
		t.Fatalf("expected half-open probe admitted, got ok=%v isProbe=%v", okProbe, isProbe)
	}

	// Concurrent caller must be blocked while probe is in flight.
	if ok, _, _ := b.allow(); ok {
		t.Fatal("second concurrent half-open probe must be rejected")
	}

	// Stale pre-transition call (gen3) finishing as abandoned, success, or failure
	// must NOT clear b.probing or mutate the half-open state.
	b.recordAbandoned(gen3, probe3)
	if ok, _, _ := b.allow(); ok {
		t.Fatal("stale recordAbandoned must not clear active probe slot")
	}
	b.recordSuccess(gen3, probe3)
	if ok, _, _ := b.allow(); ok {
		t.Fatal("stale recordSuccess must not close breaker or clear active probe slot")
	}
	b.recordFailure(gen3, probe3, errors.New("stale fail"))
	if ok, _, _ := b.allow(); ok {
		t.Fatal("stale recordFailure must not clear active probe slot")
	}

	// Active probe abandoned releases the probe slot so a fresh probe can run.
	b.recordAbandoned(genProbe, isProbe)
	okProbe2, genProbe2, isProbe2 := b.allow()
	if !okProbe2 || !isProbe2 || genProbe2 == genProbe {
		t.Fatalf("expected new probe after active probe abandoned: ok=%v isProbe=%v gen=%d (prev=%d)", okProbe2, isProbe2, genProbe2, genProbe)
	}

	// Active probe failure re-opens the breaker for another window.
	b.recordFailure(genProbe2, isProbe2, errors.New("probe failed"))
	if ok, _, _ := b.allow(); ok {
		t.Fatal("breaker must be open after failed probe")
	}

	// Advance past openFor, admit probe, and succeed → breaker closes.
	now = now.Add(6 * time.Second)
	okProbe3, genProbe3, isProbe3 := b.allow()
	if !okProbe3 || !isProbe3 {
		t.Fatalf("expected probe after second open window, got ok=%v isProbe=%v", okProbe3, isProbe3)
	}
	b.recordSuccess(genProbe3, isProbe3)
	if ok, _, probe := b.allow(); !ok || probe {
		t.Fatalf("expected closed breaker after probe success, got ok=%v probe=%v", ok, probe)
	}
}
