package toolindex

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/netsec"
)

// UpstreamSpec names a single MCP upstream server.
// Name is the logical identifier (matches Tool.Upstream); URL is the base
// address — the refresher POSTs to <URL>/mcp.
type UpstreamSpec struct {
	Name string
	URL  string
}

// Refresher periodically fetches tools/list from each configured upstream and
// atomically replaces the contents of an Index with the merged result.
//
// Partial failure (some upstreams succeed, some fail) is tolerated: the index
// is populated with the tools from the successful upstreams, and per-upstream
// errors are recorded in Stats. A cycle where every upstream fails returns an
// error from RefreshOnce and does not update the index.
//
// Negative cache: when an upstream fails, subsequent cycles skip it for an
// exponentially-increasing backoff window (initial 30s, doubling each
// consecutive failure, capped at 30m). A success resets the backoff.
// Without this, a refresher with a 60s interval would issue a 10s timeout
// HTTP call against a dead upstream every minute forever; with it, the
// retry cadence backs off to 30m once an outage is confirmed.
type Refresher struct {
	idx       *Index
	upstreams []UpstreamSpec
	interval  time.Duration
	hc        *http.Client

	// Negative-cache knobs. Zero values are replaced by sane defaults in
	// NewRefresher; exposed as fields so tests can shorten the windows.
	failureInitialBackoff time.Duration
	failureMaxBackoff     time.Duration
	now                   func() time.Time // for tests; defaults to time.Now

	mu          sync.RWMutex
	lastRefresh time.Time
	lastErrors  []string
	failures    map[string]failureState // upstream name → backoff state
	// CacheableResult (SEP-2549) state. freshUntil holds each upstream's
	// per-list freshness deadline: now + min(interval, upstream ttlMs).
	// cachedTools retains the last successful list so a still-fresh upstream
	// keeps its tools in the merged index without a refetch. private marks
	// upstreams whose list declared cacheScope:"private" — a shared cache
	// (this index) must not hold them.
	freshUntil  map[string]time.Time
	cachedTools map[string][]Tool
	private     map[string]bool

	refreshes atomic.Int64
	errors    atomic.Int64
	skipped   atomic.Int64 // count of upstream fetches skipped due to backoff
	started   atomic.Bool
}

// failureState tracks per-upstream negative-cache state. Reset on success.
type failureState struct {
	consecutive int
	nextAttempt time.Time
	lastError   string
}

// RefresherStats is a point-in-time snapshot of Refresher telemetry.
type RefresherStats struct {
	LastRefresh time.Time
	LastErrors  []string // per-upstream "name: err msg" entries from the last cycle
	Tools       int      // current index size
	Refreshes   int64    // total successful refresh cycles
	Errors      int64    // total upstream errors across all cycles
	Skipped     int64    // total upstream fetches skipped due to negative-cache backoff

	// Backoffs reports per-upstream backoff state at snapshot time.
	// Empty when no upstreams are currently in backoff. Useful for
	// `mcpgw upstream list --json` ops surfacing.
	Backoffs []UpstreamBackoff

	// PrivateUpstreams lists upstreams whose tools/list declared
	// cacheScope:"private" (SEP-2549) and are therefore excluded from the
	// shared index. Their tools resolve via normal routing (passthrough).
	PrivateUpstreams []string
}

// UpstreamBackoff is one entry in RefresherStats.Backoffs.
type UpstreamBackoff struct {
	Name             string
	NextAttempt      time.Time
	ConsecutiveFails int
	LastError        string
}

// Defaults for the negative-cache backoff schedule. Initial = one
// refresh-interval-ish; max = 30m so even a long outage retries hourly-ish.
const (
	defaultFailureInitialBackoff = 30 * time.Second
	defaultFailureMaxBackoff     = 30 * time.Minute
)

// NewRefresher constructs a Refresher that will merge tools from the given
// upstreams into idx on every interval tick.
func NewRefresher(idx *Index, upstreams []UpstreamSpec, interval time.Duration) *Refresher {
	return &Refresher{
		idx:                   idx,
		upstreams:             upstreams,
		interval:              interval,
		hc:                    &http.Client{Timeout: 10 * time.Second, CheckRedirect: netsec.RejectRedirect},
		failureInitialBackoff: defaultFailureInitialBackoff,
		failureMaxBackoff:     defaultFailureMaxBackoff,
		now:                   time.Now,
		failures:              map[string]failureState{},
		freshUntil:            map[string]time.Time{},
		cachedTools:           map[string][]Tool{},
		private:               map[string]bool{},
	}
}

// RefreshOnce fetches tools/list from all upstreams synchronously and replaces
// the index with the merged result. It returns nil when at least one upstream
// succeeded or was skipped due to backoff (i.e. we have nothing new to say
// about it), and a non-nil error only when every non-skipped upstream failed.
//
// Backoff handling: upstreams whose nextAttempt is in the future are skipped
// silently. They count toward stats.Skipped (so an operator can see "X
// fetches saved by the negative cache") but their previous error is still
// surfaced in lastErrors so dashboards keep seeing the issue.
func (r *Refresher) RefreshOnce(ctx context.Context) error {
	var (
		merged    []Tool
		seen      = make(map[string]struct{})
		errs      []string
		successes int
		attempted int
	)

	now := r.now()
	for _, up := range r.upstreams {
		r.mu.RLock()
		fs, hasFailure := r.failures[up.Name]
		fresh := now.Before(r.freshUntil[up.Name])
		cached := r.cachedTools[up.Name]
		r.mu.RUnlock()
		if hasFailure && now.Before(fs.nextAttempt) {
			// Still in backoff. Re-publish the prior error so a metrics
			// scraper sees the upstream is still unhealthy, and tick the
			// skip counter.
			errs = append(errs, fmt.Sprintf("%s: skipped (backoff until %s): %s",
				up.Name, fs.nextAttempt.Format(time.RFC3339), fs.lastError))
			r.skipped.Add(1)
			continue
		}
		if fresh {
			// CacheableResult freshness (SEP-2549): the upstream's last list
			// is still within min(interval, ttlMs) — reuse it instead of
			// refetching, so a short-ttl sibling doesn't drag every upstream
			// onto its cadence.
			merged = mergeTools(merged, seen, cached, up.Name)
			continue
		}
		attempted++
		tools, meta, err := r.fetchOne(ctx, up)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", up.Name, err))
			r.errors.Add(1)
			r.recordFailure(up.Name, err, now)
			continue
		}
		// Success: clear any backoff state for this upstream.
		r.clearFailure(up.Name)
		successes++

		// Freshness deadline: the configured interval, tightened by the
		// upstream's ttlMs when shorter. A longer ttl never slows the
		// operator's chosen cadence down.
		eff := r.interval
		if meta.ttl > 0 && meta.ttl < eff {
			eff = meta.ttl
		}

		if meta.private {
			// cacheScope:"private" forbids shared caches from holding this
			// list — and the merged index is shared across all clients. Keep
			// the upstream out of the index (its tools resolve via normal
			// routing, i.e. passthrough) and keep polling on cadence in case
			// the scope changes.
			slog.Warn("toolindex: upstream tools/list is cacheScope=private; excluded from shared index",
				"upstream", up.Name, "tools", len(tools))
			r.mu.Lock()
			r.private[up.Name] = true
			delete(r.cachedTools, up.Name)
			r.freshUntil[up.Name] = now.Add(eff)
			r.mu.Unlock()
			continue
		}

		r.mu.Lock()
		delete(r.private, up.Name)
		r.cachedTools[up.Name] = tools
		r.freshUntil[up.Name] = now.Add(eff)
		r.mu.Unlock()
		merged = mergeTools(merged, seen, tools, up.Name)
	}

	// Only replace the index when at least one upstream succeeded.
	if successes > 0 {
		r.idx.Replace(merged)
	}

	r.mu.Lock()
	r.lastRefresh = now
	r.lastErrors = errs
	r.mu.Unlock()

	// Return error only when we actually tried something and every try
	// failed. If everything was skipped because of backoff, we have no new
	// information — the previous-cycle data is still authoritative and
	// returning nil prevents the Start loop from spamming logs.
	if attempted > 0 && successes == 0 {
		return fmt.Errorf("toolindex: all %d attempted upstream(s) failed: %s",
			attempted, strings.Join(errs, "; "))
	}
	r.refreshes.Add(1)
	return nil
}

// mergeTools appends tools to merged with first-wins name dedup, stamping the
// upstream name on each entry.
func mergeTools(merged []Tool, seen map[string]struct{}, tools []Tool, upstream string) []Tool {
	for _, t := range tools {
		if _, dup := seen[t.Name]; dup {
			slog.Debug("toolindex: duplicate tool name; first wins",
				"name", t.Name,
				"kept_upstream", findUpstreamForTool(merged, t.Name),
				"skipped_upstream", upstream)
			continue
		}
		t.Upstream = upstream
		merged = append(merged, t)
		seen[t.Name] = struct{}{}
	}
	return merged
}

// nextDelay returns how long the refresh loop should sleep before the next
// cycle: the configured interval, shortened to the earliest per-upstream
// freshness deadline (short ttlMs lists refetch sooner), floored at 1s (or
// the configured interval, if shorter) so a tiny or elapsed ttl cannot
// busy-loop the refresher below the operator's chosen cadence.
func (r *Refresher) nextDelay() time.Duration {
	d := r.interval
	now := r.now()
	r.mu.RLock()
	for name, fu := range r.freshUntil {
		if _, failed := r.failures[name]; failed {
			continue
		}
		if until := fu.Sub(now); until < d {
			d = until
		}
	}
	r.mu.RUnlock()
	floor := time.Second
	if r.interval < floor {
		floor = r.interval
	}
	if d < floor {
		d = floor
	}
	return d
}

// recordFailure updates the per-upstream backoff state after a fetchOne
// error. Backoff doubles each consecutive failure, capped at
// failureMaxBackoff. Caller must NOT hold r.mu.
func (r *Refresher) recordFailure(name string, err error, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.freshUntil, name)
	fs := r.failures[name]
	fs.consecutive++
	// 30s, 60s, 2m, 4m, 8m, 16m, 30m (cap).
	backoff := r.failureInitialBackoff << (fs.consecutive - 1)
	if backoff <= 0 || backoff > r.failureMaxBackoff {
		backoff = r.failureMaxBackoff
	}
	fs.nextAttempt = now.Add(backoff)
	fs.lastError = err.Error()
	r.failures[name] = fs
}

// clearFailure removes negative-cache state for an upstream after a
// successful fetch. Caller must NOT hold r.mu.
func (r *Refresher) clearFailure(name string) {
	r.mu.Lock()
	delete(r.failures, name)
	r.mu.Unlock()
}

// Start launches a background refresh loop that runs until ctx is cancelled.
// Returns a cancel function that stops THIS refresher specifically without
// affecting the parent context.
//
// Calling Start more than once is a programmer error. The second call returns
// a no-op cancel and does not start a second goroutine — the atomic.Bool guard
// is defence-in-depth to prevent goroutine leaks if the call site is wrong.
func (r *Refresher) Start(ctx context.Context) func() {
	if !r.started.CompareAndSwap(false, true) {
		// Already started; return a no-op cancel rather than leaking a goroutine.
		return func() {}
	}
	childCtx, cancel := context.WithCancel(ctx)
	go func() {
		// Run one cycle immediately so the index is populated before the first tick.
		if err := r.RefreshOnce(childCtx); err != nil {
			slog.Warn("toolindex: initial refresh failed", "err", err)
		}

		// Dynamic cadence instead of a fixed ticker: a short upstream ttlMs
		// (SEP-2549) needs an earlier wake-up than the configured interval,
		// and nextDelay() knows the earliest per-upstream deadline.
		timer := time.NewTimer(r.nextDelay())
		defer timer.Stop()

		for {
			select {
			case <-childCtx.Done():
				return
			case <-timer.C:
				if err := r.RefreshOnce(childCtx); err != nil {
					slog.Warn("toolindex: refresh failed", "err", err)
				}
				timer.Reset(r.nextDelay())
			}
		}
	}()
	return cancel
}

// Stats returns a concurrent-safe snapshot of the refresher's telemetry.
func (r *Refresher) Stats() RefresherStats {
	r.mu.RLock()
	errs := append([]string(nil), r.lastErrors...)
	lr := r.lastRefresh
	var backoffs []UpstreamBackoff
	for name, fs := range r.failures {
		backoffs = append(backoffs, UpstreamBackoff{
			Name:             name,
			NextAttempt:      fs.nextAttempt,
			ConsecutiveFails: fs.consecutive,
			LastError:        fs.lastError,
		})
	}
	var private []string
	for name := range r.private {
		private = append(private, name)
	}
	r.mu.RUnlock()

	return RefresherStats{
		LastRefresh:      lr,
		LastErrors:       errs,
		Tools:            r.idx.Len(),
		Refreshes:        r.refreshes.Load(),
		Errors:           r.errors.Load(),
		Skipped:          r.skipped.Load(),
		Backoffs:         backoffs,
		PrivateUpstreams: private,
	}
}

// listMeta carries the CacheableResult fields (SEP-2549) of a tools/list
// response. Zero values mean the upstream declared nothing (legacy dialect).
type listMeta struct {
	ttl     time.Duration // from ttlMs; 0 = undeclared
	private bool          // cacheScope == "private"
}

// maxListPages bounds how many tools/list pages fetchOne will follow for one
// upstream; a misbehaving upstream that keeps minting fresh cursors is cut off
// with an error instead of looping forever.
const maxListPages = 100

// maxListBody caps each individual tools/list response body (4 MiB) to guard
// against runaway upstreams.
const maxListBody = 4 * 1024 * 1024

// maxListTotalBytes caps the total response bytes consumed across all pages of
// one upstream's tools/list (16 MiB). maxListPages * maxListBody alone would
// allow ~400 MiB of transfer from a single misbehaving upstream.
const maxListTotalBytes = 16 * 1024 * 1024

// maxListTools caps the total number of tools accepted across all pages of one
// upstream's tools/list, bounding the objects retained per refresh.
const maxListTools = 10000

// fetchOne issues tools/list JSON-RPC calls to one upstream, following
// result.nextCursor pagination, and returns the concatenated tools plus their
// CacheableResult metadata. Each response body is capped at maxListBody, and
// at most maxListPages pages are fetched; a cursor that repeats is an error.
// The listing as a whole is also bounded: more than maxListTotalBytes of
// response bytes or more than maxListTools tools across pages is an error.
//
// CacheableResult metadata across pages: the listing is only as fresh as its
// shortest-lived page, so the combined ttl is the shortest positive ttlMs seen
// on any page (0 if no page declared one). The combined scope is private if
// any page says cacheScope "private", since one private page taints the whole
// listing for a shared index.
func (r *Refresher) fetchOne(ctx context.Context, up UpstreamSpec) ([]Tool, listMeta, error) {
	var (
		all    []Tool
		meta   listMeta
		cursor string
		seen   = map[string]bool{}
		total  int // response bytes consumed across pages
	)
	for page := 0; page < maxListPages; page++ {
		tools, next, pm, n, err := r.fetchPage(ctx, up, cursor)
		if err != nil {
			return nil, listMeta{}, err
		}
		total += n
		if total > maxListTotalBytes {
			return nil, listMeta{}, fmt.Errorf("tools/list exceeded %d total bytes across pages", maxListTotalBytes)
		}
		all = append(all, tools...)
		if len(all) > maxListTools {
			return nil, listMeta{}, fmt.Errorf("tools/list exceeded %d tools", maxListTools)
		}
		if pm.private {
			meta.private = true
		}
		if pm.ttl > 0 && (meta.ttl == 0 || pm.ttl < meta.ttl) {
			meta.ttl = pm.ttl
		}
		if next == "" {
			return all, meta, nil
		}
		if seen[next] {
			return nil, listMeta{}, fmt.Errorf("tools/list pagination loop: cursor %q repeated", next)
		}
		seen[next] = true
		cursor = next
	}
	return nil, listMeta{}, fmt.Errorf("tools/list exceeded %d pages", maxListPages)
}

// fetchPage requests one tools/list page (cursor "" = first page) and returns
// its tools, the next cursor ("" when there are no more pages) and the page's
// CacheableResult metadata, plus the number of response body bytes consumed
// (counted toward the per-upstream aggregate budget in fetchOne).
func (r *Refresher) fetchPage(ctx context.Context, up UpstreamSpec, cursor string) ([]Tool, string, listMeta, int, error) {
	const rpcID = 1

	reqDoc := map[string]any{"jsonrpc": "2.0", "id": rpcID, "method": "tools/list"}
	if cursor != "" {
		reqDoc["params"] = map[string]string{"cursor": cursor}
	}
	reqBody, err := json.Marshal(reqDoc)
	if err != nil {
		return nil, "", listMeta{}, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, upstreamMCPURL(up.URL), bytes.NewReader(reqBody))
	if err != nil {
		return nil, "", listMeta{}, 0, netsec.SanitizeURLError(err)
	}
	req.Header.Set("Content-Type", "application/json")
	// Streamable HTTP servers answer 406 unless both types are acceptable.
	req.Header.Set("Accept", "application/json, text/event-stream")

	resp, err := r.hc.Do(req)
	if err != nil {
		return nil, "", listMeta{}, 0, netsec.SanitizeURLError(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return nil, "", listMeta{}, 0, fmt.Errorf("HTTP %s", resp.Status)
	}

	var raw []byte
	var n int
	if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mt == "text/event-stream" {
		// Parse incrementally: an upstream may send the response event and
		// keep the stream open, so reading to EOF would block until the client
		// timeout. Still bounded by maxListBody bytes in total.
		body := &countingReader{r: io.LimitReader(resp.Body, maxListBody)}
		raw, err = sseJSONRPCResponse(body, rpcID)
		n = body.n
		if err != nil {
			if n >= maxListBody && errors.Is(err, errSSENoResponse) {
				return nil, "", listMeta{}, n, fmt.Errorf("SSE response exceeded %d bytes without a JSON-RPC result or error", maxListBody)
			}
			return nil, "", listMeta{}, n, err
		}
	} else {
		raw, err = io.ReadAll(io.LimitReader(resp.Body, maxListBody+1))
		n = len(raw)
		if err != nil {
			return nil, "", listMeta{}, n, fmt.Errorf("read response: %w", err)
		}
		if n > maxListBody {
			return nil, "", listMeta{}, maxListBody, fmt.Errorf("response exceeded %d byte limit", maxListBody)
		}
	}

	var env struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  *struct {
			Tools      []Tool `json:"tools"`
			NextCursor string `json:"nextCursor"`
			TTLMs      int64  `json:"ttlMs"`
			CacheScope string `json:"cacheScope"`
		} `json:"result"`
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, "", listMeta{}, n, fmt.Errorf("parse response: %w", err)
	}
	if env.JSONRPC != "2.0" {
		return nil, "", listMeta{}, n, fmt.Errorf("invalid jsonrpc version %q", env.JSONRPC)
	}
	if string(bytes.TrimSpace(env.ID)) != strconv.Itoa(rpcID) {
		return nil, "", listMeta{}, n, fmt.Errorf("mismatched JSON-RPC id %s", bytes.TrimSpace(env.ID))
	}
	if env.Error != nil {
		return nil, "", listMeta{}, n, fmt.Errorf("JSON-RPC error %d: %s", env.Error.Code, env.Error.Message)
	}
	if env.Result == nil {
		return nil, "", listMeta{}, n, errors.New("JSON-RPC response missing result")
	}

	meta := listMeta{private: env.Result.CacheScope == "private"}
	if env.Result.TTLMs > 0 {
		meta.ttl = time.Duration(env.Result.TTLMs) * time.Millisecond
	}
	return env.Result.Tools, env.Result.NextCursor, meta, n, nil
}

// errSSENoResponse is returned when an SSE stream ends without carrying the
// JSON-RPC response being waited for.
var errSSENoResponse = errors.New("SSE response contained no JSON-RPC result or error")

// countingReader counts the bytes read through it.
type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// sseJSONRPCResponse reads a text/event-stream incrementally and extracts the
// JSON-RPC response with the given id. Each event's data: lines are joined with
// "\n"; the first event whose data is a JSON object carrying the id and a
// result or error wins, and is returned as soon as the event is dispatched (by
// its blank line) without waiting for the stream to close. Server-initiated
// requests/notifications in the stream are skipped. Callers bound the total
// bytes read by wrapping the reader.
func sseJSONRPCResponse(body io.Reader, id int) ([]byte, error) {
	var data []string
	flush := func() []byte {
		if len(data) == 0 {
			return nil
		}
		payload := []byte(strings.Join(data, "\n"))
		data = data[:0]
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  json.RawMessage `json:"error"`
		}
		if json.Unmarshal(payload, &msg) != nil {
			return nil
		}
		if msg.Result == nil && msg.Error == nil {
			return nil
		}
		if string(bytes.TrimSpace(msg.ID)) != strconv.Itoa(id) {
			return nil
		}
		return payload
	}

	br := bufio.NewReader(body)
	for {
		line, err := br.ReadString('\n')
		if line != "" || err == nil {
			line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
			if line == "" { // blank line dispatches the event
				if p := flush(); p != nil {
					return p, nil
				}
			} else if v, ok := strings.CutPrefix(line, "data:"); ok {
				data = append(data, strings.TrimPrefix(v, " "))
			}
		}
		if err != nil {
			if err != io.EOF {
				return nil, fmt.Errorf("read response: %w", err)
			}
			break
		}
	}
	if p := flush(); p != nil { // stream ended without a trailing blank line
		return p, nil
	}
	return nil, errSSENoResponse
}

// upstreamMCPURL appends "/mcp" to the base URL, trimming any trailing slash
// first. This mirrors the convention used by the proxy package.
func upstreamMCPURL(base string) string {
	u, err := url.Parse(base)
	if err != nil {
		return base + "/mcp"
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/mcp"
	return u.String()
}

// findUpstreamForTool returns the Upstream field of the first tool in merged
// whose Name matches. Used for debug logging only.
func findUpstreamForTool(merged []Tool, name string) string {
	for _, t := range merged {
		if t.Name == name {
			return t.Upstream
		}
	}
	return ""
}
