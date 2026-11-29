package oauth

import (
	"container/list"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	neturl "net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/netsec"
	"golang.org/x/sync/singleflight"
)

const (
	defaultCIMDNegativeCacheTTL = 30 * time.Second
	maxConcurrentCIMDFetches    = 8
)

var errCIMDOverloaded = errors.New("cimd: fetch admission full")

// ClientMetadata holds the fields from an OAuth 2.1 Client ID Metadata Document
// (CIMD). Only the fields relevant to audit-log enrichment are included; unknown
// fields are silently ignored during JSON unmarshal.
type ClientMetadata struct {
	ClientID     string   `json:"client_id"`
	ClientName   string   `json:"client_name,omitempty"`
	ClientURI    string   `json:"client_uri,omitempty"`
	LogoURI      string   `json:"logo_uri,omitempty"`
	TOSURI       string   `json:"tos_uri,omitempty"`
	PolicyURI    string   `json:"policy_uri,omitempty"`
	RedirectURIs []string `json:"redirect_uris,omitempty"`
	Scopes       []string `json:"scopes,omitempty"`
}

// CIMDConfig controls the behaviour of CIMDFetcher. Zero values are replaced
// with safe defaults inside NewCIMDFetcher.
type CIMDConfig struct {
	// Timeout is the per-request HTTP deadline. Default: 5s.
	Timeout time.Duration
	// MaxBodyBytes caps the response body size. Default: 64 KiB.
	MaxBodyBytes int64
	// CacheTTL is how long a successfully fetched document is cached. Default: 1h.
	CacheTTL time.Duration
	// NegativeCacheTTL is how long a failed fetch is cached. Default: 30s.
	// It is an internal tuning/test seam and is not exposed in YAML config.
	NegativeCacheTTL time.Duration
	// MaxEntries caps the number of distinct client_id URLs held in the LRU
	// cache. When exceeded, the least-recently-used entry is evicted on
	// insert. Default: 1024. Set to a negative value to disable eviction
	// (unbounded; pre-this-change behavior) — useful only for benchmarks.
	MaxEntries int
	// AllowPrivateTargets disables the SSRF dial guard so the fetcher may
	// connect to loopback/private addresses. It exists ONLY for tests that
	// point Fetch at an httptest server on 127.0.0.1; production never sets it,
	// so an attacker-supplied client_id URL cannot reach internal services or
	// the cloud metadata endpoint. Not surfaced in YAML config by design.
	AllowPrivateTargets bool
}

// cimdEntry is one slot in the in-memory cache. The list element provides
// the LRU linkage; key is held alongside so eviction can clean the map.
type cimdEntry struct {
	key     string
	md      ClientMetadata
	err     error
	expires time.Time
}

// CIMDFetcher fetches and caches OAuth Client ID Metadata Documents.
//
// The cache is bounded by an LRU (capacity = CIMDConfig.MaxEntries, default
// 1024). On insert past capacity, the least-recently-used entry is evicted.
// Reads also promote the entry to the front. This guards against a malicious
// or pathological client population enumerating distinct client_id URLs to
// pin arbitrary memory in the process.
//
// Safe for concurrent use.
type CIMDFetcher struct {
	cfg        CIMDConfig
	mu         sync.Mutex
	cache      map[string]*list.Element // value type: *list.Element whose .Value is *cimdEntry
	lru        *list.List               // newest at front; oldest at back
	maxKeys    int                      // copy of cfg.MaxEntries for the hot path; <=0 means unbounded
	hc         atomic.Pointer[http.Client]
	requests   singleflight.Group
	fetchSlots chan struct{}
}

// NewCIMDFetcher creates a ready-to-use CIMDFetcher. Zero-value fields in cfg
// are replaced with defaults: Timeout=5s, MaxBodyBytes=64 KiB, CacheTTL=1h,
// NegativeCacheTTL=30s, MaxEntries=1024.
func NewCIMDFetcher(cfg CIMDConfig) *CIMDFetcher {
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.MaxBodyBytes == 0 {
		cfg.MaxBodyBytes = 64 * 1024
	}
	if cfg.CacheTTL == 0 {
		cfg.CacheTTL = time.Hour
	}
	if cfg.NegativeCacheTTL == 0 {
		cfg.NegativeCacheTTL = defaultCIMDNegativeCacheTTL
	}
	if cfg.MaxEntries == 0 {
		cfg.MaxEntries = 1024
	}
	f := &CIMDFetcher{
		cfg:        cfg,
		cache:      map[string]*list.Element{},
		lru:        list.New(),
		maxKeys:    cfg.MaxEntries,
		fetchSlots: make(chan struct{}, maxConcurrentCIMDFetches),
	}
	f.hc.Store(newCIMDHTTPClient(cfg))
	return f
}

// newCIMDHTTPClient builds the HTTP client used for CIMD fetches. Unless
// AllowPrivateTargets is set, it installs an SSRF dial guard that refuses
// connections to non-public addresses (see internal/netsec). The guard runs
// post-DNS so it also blocks DNS-rebinding to internal hosts.
//
// Redirects are refused (netsec.RejectRedirect), matching the JWKS, guardrail,
// audit-webhook and doctor clients. The dial guard would still run on every
// hop, but following a redirect buys an https→http downgrade (an on-path
// attacker can then substitute the document) and silent fan-out to arbitrary
// public hosts per client_id. The only consumer is audit/trace enrichment, so
// the impact is log integrity — no reason to keep the hop.
func newCIMDHTTPClient(cfg CIMDConfig) *http.Client {
	if cfg.AllowPrivateTargets {
		return &http.Client{Timeout: cfg.Timeout, CheckRedirect: netsec.RejectRedirect}
	}
	return &http.Client{
		Timeout:       cfg.Timeout,
		CheckRedirect: netsec.RejectRedirect,
		Transport: &http.Transport{
			// CIMD URLs originate from the client_id claim. Do not honor ambient
			// HTTP(S) proxy settings here: a proxy connection would make the dial
			// guard validate the proxy address rather than the client-controlled
			// destination it resolves on behalf of the request.
			Proxy: nil,
			DialContext: (&net.Dialer{
				Timeout:   cfg.Timeout,
				KeepAlive: 30 * time.Second,
				Control:   netsec.DenyPrivateControl,
			}).DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          10,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   cfg.Timeout,
			ExpectContinueTimeout: time.Second,
		},
	}
}

// SetHTTPClient replaces the HTTP client used for CIMD fetch requests.
// Intended for tests that need a custom transport (e.g. to trust a
// self-signed TLS certificate from httptest.NewTLSServer). Production code
// should not call this; the client created by NewCIMDFetcher is sufficient.
// Atomic so it is safe to call concurrently with Fetch (though tests have
// no reason to do so).
func (c *CIMDFetcher) SetHTTPClient(hc *http.Client) {
	c.hc.Store(hc)
}

// Fetch retrieves the Client ID Metadata Document at url, returning the parsed
// ClientMetadata. Successful results are cached for CacheTTL and failures for
// NegativeCacheTTL. Concurrent misses for one URL share one outbound request;
// distinct outbound requests are admission-capped.
//
// Fetch validates:
//   - URL must use the "https" scheme (or "http" when AllowPrivateTargets is true).
//   - HTTP response Content-Type must start with "application/json"
//     (charset suffixes like "; charset=utf-8" are accepted via mime.ParseMediaType).
//   - Response body must not exceed MaxBodyBytes.
//   - Parsed document must contain a non-empty "client_id" matching url.
func (c *CIMDFetcher) Fetch(ctx context.Context, rawURL string) (ClientMetadata, error) {
	if err := ctx.Err(); err != nil {
		return ClientMetadata{}, err
	}
	parsed, err := neturl.Parse(rawURL)
	if err != nil || parsed.Host == "" {
		return ClientMetadata{}, fmt.Errorf("cimd: invalid url %q", rawURL)
	}
	if parsed.User != nil {
		return ClientMetadata{}, fmt.Errorf("cimd: url must not contain userinfo")
	}
	if parsed.Fragment != "" || strings.Contains(rawURL, "#") {
		return ClientMetadata{}, fmt.Errorf("cimd: url must not contain fragment")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "https" && !(c.cfg.AllowPrivateTargets && scheme == "http") {
		return ClientMetadata{}, fmt.Errorf("cimd: unsupported scheme %q (want https)", parsed.Scheme)
	}
	if md, err, ok := c.cached(rawURL); ok {
		return md, err
	}

	result := c.requests.DoChan(rawURL, func() (any, error) {
		// Another request may have populated the cache before this singleflight
		// call became the leader.
		if md, err, ok := c.cached(rawURL); ok {
			return md, err
		}

		select {
		case c.fetchSlots <- struct{}{}:
			defer func() { <-c.fetchSlots }()
		default:
			return ClientMetadata{}, errCIMDOverloaded
		}

		// The shared request must not inherit the first caller's shorter wait
		// budget: other callers may still be waiting. It remains hard-bounded by
		// the configured backend timeout even when SetHTTPClient installs a client
		// whose Timeout is zero.
		fetchCtx, cancel := context.WithTimeout(context.Background(), c.cfg.Timeout)
		defer cancel()
		md, err := c.fetch(fetchCtx, rawURL)
		if err != nil {
			c.store(rawURL, ClientMetadata{}, err, c.cfg.NegativeCacheTTL)
			return ClientMetadata{}, err
		}
		c.store(rawURL, md, nil, c.cfg.CacheTTL)
		return md, nil
	})

	select {
	case r := <-result:
		if r.Err != nil {
			return ClientMetadata{}, r.Err
		}
		return r.Val.(ClientMetadata), nil
	case <-ctx.Done():
		return ClientMetadata{}, ctx.Err()
	}
}

func (c *CIMDFetcher) cached(url string) (ClientMetadata, error, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.cache[url]; ok {
		entry := el.Value.(*cimdEntry)
		if time.Now().Before(entry.expires) {
			c.lru.MoveToFront(el)
			return entry.md, entry.err, true
		}
		c.lru.Remove(el)
		delete(c.cache, url)
	}
	return ClientMetadata{}, nil, false
}

func (c *CIMDFetcher) fetch(ctx context.Context, url string) (ClientMetadata, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return ClientMetadata{}, fmt.Errorf("cimd: build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.hc.Load().Do(req)
	if err != nil {
		return ClientMetadata{}, fmt.Errorf("cimd: fetch %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return ClientMetadata{}, fmt.Errorf("cimd: server returned %s", resp.Status)
	}

	// Validate Content-Type. mime.ParseMediaType handles "charset=utf-8" suffixes.
	ct := resp.Header.Get("Content-Type")
	mediaType, _, parseErr := mime.ParseMediaType(ct)
	if parseErr != nil || mediaType != "application/json" {
		return ClientMetadata{}, fmt.Errorf("cimd: unexpected content-type %q (want application/json)", ct)
	}

	// Read body with a hard cap. Reading MaxBodyBytes+1 lets us detect oversize
	// without buffering the entire document.
	limited := io.LimitReader(resp.Body, c.cfg.MaxBodyBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return ClientMetadata{}, fmt.Errorf("cimd: read body: %w", err)
	}
	if int64(len(body)) > c.cfg.MaxBodyBytes {
		return ClientMetadata{}, fmt.Errorf("cimd: response body exceeds %d byte limit", c.cfg.MaxBodyBytes)
	}

	var md ClientMetadata
	if err := json.Unmarshal(body, &md); err != nil {
		return ClientMetadata{}, fmt.Errorf("cimd: parse JSON: %w", err)
	}
	if md.ClientID == "" {
		return ClientMetadata{}, fmt.Errorf("cimd: document missing required client_id field")
	}
	if md.ClientID != url {
		return ClientMetadata{}, fmt.Errorf("cimd: client_id %q does not match URL %q", md.ClientID, url)
	}

	return md, nil
}

func (c *CIMDFetcher) store(url string, md ClientMetadata, err error, ttl time.Duration) {
	if ttl <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if old, ok := c.cache[url]; ok {
		c.lru.Remove(old)
		delete(c.cache, url)
	}
	entry := &cimdEntry{key: url, md: md, err: err, expires: time.Now().Add(ttl)}
	el := c.lru.PushFront(entry)
	c.cache[url] = el
	if c.maxKeys > 0 {
		for c.lru.Len() > c.maxKeys {
			oldest := c.lru.Back()
			if oldest == nil {
				break
			}
			c.lru.Remove(oldest)
			delete(c.cache, oldest.Value.(*cimdEntry).key)
		}
	}
}

// CacheLen returns the current number of cached entries. Exposed for tests
// and ops introspection (a doctor check could surface this if we wanted to
// alert on cache-pressure). Safe for concurrent use.
func (c *CIMDFetcher) CacheLen() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lru.Len()
}
