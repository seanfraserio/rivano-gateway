package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/audit"
	auditsinks "github.com/seanfraserio/rivano-gateway/internal/audit/sinks"
	"github.com/seanfraserio/rivano-gateway/internal/auth"
	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/guardrail"
	"github.com/seanfraserio/rivano-gateway/internal/oauth"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
	"github.com/seanfraserio/rivano-gateway/internal/proxy"
	"github.com/seanfraserio/rivano-gateway/internal/stdiobridge"
	"github.com/seanfraserio/rivano-gateway/internal/telemetry"
	"github.com/seanfraserio/rivano-gateway/internal/toolindex"
)

// version is set at build time via -ldflags "-X main.version=<tag>".
// goreleaser already injects {{.Version}}; defaulting to "dev" lets local
// builds report something useful instead of a misleading hard-coded tag.
var version = "dev"

// restartPending holds the names of config fields that changed on the most
// recent SIGHUP reload but cannot take effect without a process restart. It is
// surfaced on /readyz so monitoring can detect a gateway running with a partly
// applied config. nil (or empty) means nothing is pending.
var restartPending atomic.Pointer[[]string]

func main() {
	os.Exit(rootCommand().dispatch(os.Args[1:]))
}

// runServer boots the gateway and returns the process exit code. It never
// calls os.Exit itself: every startup failure is a return so deferred cleanup
// (notably pidfile removal) always runs. main/commands exit with the code.
func runServer(args []string) int {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	configPath := fs.String("config", "/etc/mcpgw/mcpgw.yaml", "path to config file")
	pidfilePath := fs.String("pidfile", "", "optional path to write the server PID for `mcpgw reload`")
	_ = fs.Parse(args)

	// Install the SIGHUP handler before the pidfile exists. Without this, a
	// reload issued while the process is still bootstrapping would hit the
	// default SIGHUP disposition and terminate it. Signals received before
	// the reload goroutine starts are buffered (capacity 1) and handled then.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)

	cfg, err := config.Load(*configPath)
	if err != nil {
		slog.Error("config load", "err", err)
		return exitConfig
	}
	// Reject metadata paths the mux cannot register safely before any route
	// is installed. A malformed pattern panics in http.ServeMux.HandleFunc.
	// The value is only used when OAuth is enabled; an inert bad value must
	// not prevent a deployment that does not serve the metadata route.
	// config.ValidateMetadataPath is the same validator config.Load applies, so
	// `config validate` and serve accept exactly the same values.
	if cfg.Auth.OAuth.Enabled {
		if err := config.ValidateMetadataPath(cfg.Auth.OAuth.MetadataPath); err != nil {
			err = fmt.Errorf("auth.oauth.metadata_path: %w", err)
			slog.Error("config invalid", "err", err)
			return exitConfig
		}
	}

	// Pidfile is opt-in: the prior behavior (no pidfile) is preserved for
	// container / systemd setups that already know the PID. When set, we
	// write it before bootstrapping the heavy components so a reload-issuer
	// is unblocked as soon as the binary is running, and remove it on exit.
	// A pidfile means "the process exists", not "ready for traffic" — that is
	// /readyz. Every failure from here on returns through the deferred removal.
	if *pidfilePath != "" {
		if err := writePidfile(*pidfilePath); err != nil {
			slog.Error("pidfile write", "path", *pidfilePath, "err", err)
			return exitIOErr
		}
		defer removePidfile(*pidfilePath)
	}

	// Rate-limit backends for the input limiter and policy rate_limit rules.
	// in_memory gives each its own isolated MemoryStore so unauthenticated IP
	// floods cannot evict authenticated policy buckets; redis shares one store
	// across replicas. Built once and re-injected on SIGHUP so buckets survive reloads.
	policyRLStore, inputRLStore, rlCloser, err := buildRateLimitStores(cfg.RateLimitStore)
	if err != nil {
		slog.Error("rate-limit store setup", "err", err)
		return exitConfig
	}
	if rlCloser != nil {
		defer rlCloser.Close() //nolint:errcheck
	}
	slog.Info("rate-limit store", "type", rateLimitStoreType(cfg.RateLimitStore))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	// Workers must survive the signal's drain window and in-flight requests.
	// Runtime leases retire old generations; this context is the final shutdown
	// backstop after the HTTP drain and reload goroutine have completed.
	runtimeCtx, stopRuntime := context.WithCancel(context.Background())
	defer stopRuntime()

	tp, err := telemetry.SetupWithVersion(ctx, cfg.Telemetry, version)
	if err != nil {
		slog.Error("telemetry setup", "err", err)
		return exitInternal
	}
	var tpShutdownOnce sync.Once
	shutdownTP := func(c context.Context) {
		tpShutdownOnce.Do(func() {
			if err := tp.Shutdown(c); err != nil {
				slog.Error("telemetry shutdown", "err", err)
			}
		})
	}
	defer func() {
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		shutdownTP(c)
	}()

	sinkManager, err := auditsinks.NewManager(cfg.Audit.Sinks)
	if err != nil {
		slog.Error("audit sinks setup", "err", err)
		return exitCantCreate
	}
	var initialSinksShutdown atomic.Bool
	defer func() {
		if initialSinksShutdown.Swap(true) {
			return
		}
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := sinkManager.Shutdown(c); err != nil {
			slog.Error("audit shutdown", "err", err)
		}
	}()

	auditLog, err := audit.NewLogger(cfg.Audit.Path, cfg.Audit.MaxSizeMB, cfg.Audit.CompressRotated, audit.WithSink(sinkManager))
	if err != nil {
		slog.Error("audit setup", "err", err)
		return exitCantCreate
	}
	var sinkReadiness atomic.Pointer[auditSinkReadiness]
	sinkReadiness.Store(&auditSinkReadiness{active: sinkManager})
	defer func() {
		if current, ok := auditLog.SetSink(nil).(*auditsinks.Manager); ok && current != nil {
			if current == sinkManager {
				initialSinksShutdown.Store(true)
			}
			c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := current.Shutdown(c); err != nil {
				slog.Error("audit shutdown", "err", err)
			}
			cancel()
		}
		if err := auditLog.Close(); err != nil {
			slog.Error("audit close", "err", err)
		}
	}()

	eng, err := policy.NewEngineWithPolicy(cfg.Policy)
	if err != nil {
		slog.Error("policy compile", "err", err)
		return exitConfig
	}
	eng.UseRateLimitStore(policyRLStore)
	guardrailReg, err := guardrail.NewRegistry(cfg.Guardrails)
	if err != nil {
		slog.Error("guardrail setup", "err", err)
		return exitConfig
	}
	authStore, err := newAuthStore(cfg.Auth)
	if err != nil {
		slog.Error("auth setup", "err", err)
		return exitConfig
	}
	// The OAuth verifier starts a background JWKS refresh goroutine bound to
	// the context it receives. On SIGHUP we hot-swap the verifier, so each
	// one gets its own cancellable child context — the old one is cancelled
	// after its last in-flight request returns (prevents use after retirement).
	verifierCtx, verifierCancel := context.WithCancel(runtimeCtx)
	oauthVerifier, err := newOAuthVerifier(verifierCtx, cfg.Auth.OAuth, cfg.Identity.PrincipalClaim, cfg.Identity.GroupsClaim)
	if err != nil {
		verifierCancel()
		slog.Error("oauth setup", "err", err)
		return exitConfig
	}
	if shouldWarnPublicURL(cfg) {
		slog.Warn("oauth metadata advertises listen address",
			"listen", cfg.Listen,
			"advice", "set auth.oauth.public_url to your public hostname; clients fetching the metadata document will otherwise see the bind address")
	}
	// Fail-loud when the gateway accepts unauthenticated traffic on a publicly
	// reachable interface. authStore and oauthVerifier are both nil exactly when
	// the proxy skips its auth block entirely (proxy.go), so this is the same
	// condition the request path sees (SEC-5).
	if authStore == nil && oauthVerifier == nil && listenIsExposed(cfg.Listen) {
		slog.Warn("authentication is DISABLED on a non-loopback listener — every client can reach all upstreams unauthenticated",
			"listen", cfg.Listen,
			"advice", "enable auth.keys or auth.oauth, or bind listen to 127.0.0.1 for local-only use")
	}
	inputLimiter := proxy.NewInputLimiter(cfg.InputRateLimit)
	inputLimiter.UseStore(inputRLStore)

	upMap := map[string]string{}
	for _, u := range cfg.Upstreams {
		upMap[u.Name] = u.URL
	}

	toolIdx, cancelToolIndex := newToolIndexAndRefresher(runtimeCtx, cfg)
	defer cancelToolIndex()

	h := proxy.NewHandler(proxy.Deps{
		RuntimeCleanup:    verifierCancel,
		Engine:            eng,
		Guardrails:        guardrailReg,
		Audit:             auditLog,
		Tracer:            tp.Tracer("mcpgw"),
		Upstreams:         upMap,
		Routes:            cfg.Routes,
		DefaultUpstream:   cfg.DefaultUpstream,
		AuthStore:         authStore,
		AuthHeader:        cfg.Auth.EffectiveHeader(),
		AuthScheme:        cfg.Auth.EffectiveScheme(),
		AuthSchemeSet:     cfg.Auth.SchemeSet,
		InputLimiter:      inputLimiter,
		OAuthVerifier:     oauthVerifier,
		CIMDFetcher:       newCIMDFetcher(cfg.Auth.OAuth.CIMD),
		MetadataURL:       metadataURL(cfg),
		ToolIndex:         toolIdx,
		ToolSearchMode:    cfg.ToolSearch.Mode,
		ToolSearchMax:     cfg.ToolSearch.MaxResults,
		ToolSearchRefresh: cfg.ToolSearch.RefreshInterval,
		SSEMaxFrameBytes:  cfg.MaxSSEFrameBytes,

		AllowedProtocolVersions: cfg.AllowedProtocolVersions,
		TaskAffinityMaxEntries:  cfg.TaskAffinity.MaxEntries,
		TaskAffinityTTL:         cfg.TaskAffinity.TTL,

		SubscriptionsMaxFrames:   cfg.Subscriptions.MaxFrames,
		SubscriptionsIdleTimeout: cfg.Subscriptions.IdleTimeout,

		TrustIncomingTraceContext: cfg.Telemetry.TrustIncomingTraceContext,
		TrustedProxies:            cfg.TrustedProxies,
		SessionBindingKey:         []byte(cfg.SessionBindingKey),
	})

	defer h.Close()

	mux := http.NewServeMux()
	mux.Handle("POST /mcp", h)
	// RFC 9728 protected-resource metadata — no auth required (discovery endpoint).
	// MetadataURL changes (e.g. new PublicURL) require a restart since the mux
	// is fixed at startup; SIGHUP only swaps the verifier, not mux routes.
	if cfg.Auth.OAuth.Enabled {
		mux.HandleFunc("GET "+metadataPath(cfg), func(w http.ResponseWriter, r *http.Request) {
			doc := map[string]any{
				"resource":                 publicResourceURL(cfg),
				"authorization_servers":    []string{cfg.Auth.OAuth.Issuer},
				"bearer_methods_supported": []string{"header"},
			}
			if scopes := cfg.Auth.OAuth.RequiredScopes; len(scopes) > 0 {
				doc["scopes_supported"] = scopes
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "public, max-age=3600")
			_ = json.NewEncoder(w).Encode(doc)
		})
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	})
	// draining flips to true when a shutdown signal arrives, so /readyz reports
	// 503 (stage 1 of the two-stage drain) before in-flight requests are drained.
	var draining atomic.Bool
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		var pending []string
		if p := restartPending.Load(); p != nil {
			pending = *p
		}
		var dropped uint64
		if state := sinkReadiness.Load(); state != nil {
			dropped = state.total()
		}
		writeReadyzForRequest(w, r, draining.Load(), pending, dropped)
	})

	srv := newGatewayServer(cfg.Listen, mux)
	var tlsReloader *listenerTLSReloader
	if cfg.TLS.Enabled() {
		tlsReloader, err = newListenerTLSReloader(cfg.TLS)
		if err != nil {
			slog.Error("tls setup", "err", err)
			return exitConfig
		}
		srv.TLSConfig = tlsReloader.ServerConfig()
	}

	// SIGHUP: stage and atomically publish the complete request runtime.
	appliedCfg := cfg
	var cfgLive atomic.Pointer[config.Config]
	cfgLive.Store(cfg)
	reloadDone := make(chan struct{})
	go func() {
		defer close(reloadDone)
		for {
			select {
			case <-ctx.Done():
				return
			case <-hup:
			}

			c, err := config.Load(*configPath)
			if err != nil {
				slog.Error("reload failed", "err", err)
				continue
			}
			// A malformed metadata path cannot be registered on the mux; the
			// running route is frozen at startup, so reject the reload rather
			// than report it as an applied change and fail the next restart.
			if c.Auth.OAuth.Enabled {
				if err := config.ValidateMetadataPath(c.Auth.OAuth.MetadataPath); err != nil {
					err = fmt.Errorf("auth.oauth.metadata_path: %w", err)
					slog.Error("reload failed", "err", err)
					continue
				}
			}
			if cfgLive.Load().TLS.Enabled() != c.TLS.Enabled() {
				slog.Error("reload failed", "err", "tls enabled/disabled changes require restart")
				continue
			}
			// Freeze restart-only fields to their live values before staging any
			// replacement resources. Every constructor below must see the same
			// effective config that cfgLive will publish after the swap.
			nextAppliedCfg, restartOnly := appliedConfigAfterReload(appliedCfg, c)
			var applyTLSReload func()
			if tlsReloader != nil {
				nextTLSConfig, err := loadListenerTLSConfig(nextAppliedCfg.TLS)
				if err != nil {
					slog.Error("tls reload failed", "err", err)
					continue
				}
				applyTLSReload = func() {
					tlsReloader.Store(nextTLSConfig)
				}
			}
			newSinkManager, err := auditsinks.NewManager(nextAppliedCfg.Audit.Sinks)
			if err != nil {
				slog.Error("audit sinks setup on reload", "err", err)
				continue
			}
			nextRuntime, cleanupRuntime, err := stageProxyRuntimeWithStores(ctx, runtimeCtx, nextAppliedCfg, policyRLStore, inputRLStore, toolIdx)
			if err != nil {
				_ = newSinkManager.Shutdown(ctx)
				slog.Error("runtime setup on reload", "err", err)
				continue
			}
			if ctx.Err() != nil {
				cleanupRuntime()
				_ = newSinkManager.Shutdown(ctx)
				return
			}
			// Ownership transfers only after every fallible staging step has
			// succeeded. Old workers remain usable until old requests release.
			h.SwapRuntime(nextRuntime, cleanupRuntime)
			if applyTLSReload != nil {
				applyTLSReload()
			}
			oldSink := auditLog.SetSink(newSinkManager)
			for {
				current := sinkReadiness.Load()
				if sinkReadiness.CompareAndSwap(current, current.withActive(newSinkManager)) {
					break
				}
			}
			if oldManager, ok := oldSink.(*auditsinks.Manager); ok && oldManager != nil {
				flushCtx, cancel := context.WithTimeout(ctx, auditCleanupBudget)
				if err := oldManager.Shutdown(flushCtx); err != nil {
					slog.Error("audit sink retirement", "err", err)
				}
				cancel()
				watchAuditRetirement(&sinkReadiness, oldManager.ShutdownDone())
			}
			appliedCfg = nextAppliedCfg
			if len(restartOnly) > 0 {
				slog.Warn("config reloaded, but some changed fields need a restart to take effect",
					"restart_only_fields", restartOnly)
				// Surface to /readyz so monitoring sees the partly-applied config.
				restartPending.Store(&restartOnly)
			} else {
				restartPending.Store(nil)
			}
			cfgLive.Store(nextAppliedCfg)
			slog.Info("config reloaded")

		}
	}()

	// Graceful shutdown: two-stage drain on signal. Stage 1 flips /readyz to 503
	// and waits drain_signal_window for the LB to stop routing; stage 2 drains
	// in-flight requests (incl. long SSE) for up to shutdown.grace. Both default
	// to the historical single-stage 30s behavior (window 0, grace 30s).
	var listenFailed atomic.Bool
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		drainWindow := cfg.Shutdown.DrainSignalWindow
		if listenFailed.Load() {
			drainWindow = 0
		}
		slog.Info("shutdown: draining",
			"drain_signal_window", drainWindow,
			"grace", cfg.Shutdown.Grace)
		shutdownCtx, cancel := context.WithTimeout(context.Background(), drainWindow+cfg.Shutdown.Grace+auditCleanupBudget)
		defer cancel()
		err := shutdownLifecycle(shutdownCtx, srv, &draining, drainWindow, cfg.Shutdown.Grace, reloadDone, func(cleanupCtx context.Context) {
			stopRuntime()
			h.Close()
			if current, ok := auditLog.SetSink(nil).(*auditsinks.Manager); ok && current != nil {
				if current == sinkManager {
					initialSinksShutdown.Store(true)
				}
				if err := current.Shutdown(cleanupCtx); err != nil {
					slog.Error("audit shutdown", "err", err)
				}
			}
			shutdownTP(cleanupCtx)
		})
		if err != nil {
			slog.Error("graceful shutdown", "err", err)
			_ = srv.Close() // terminate connections that outlived the grace period
		}
	}()

	live := cfgLive.Load()
	slog.Info("mcpgw listening", "addr", live.Listen, "tls", live.TLS.Enabled())
	if err := serveListener(srv, live.TLS.Enabled()); err != nil && err != http.ErrServerClosed {
		slog.Error("listen", "err", err)
		listenFailed.Store(true)
		stop()
		<-shutdownDone
		return exitInternal
	}
	// ListenAndServe returns when Shutdown starts, before requests finish.
	// Keep runtime workers and shared resources alive through that drain.
	<-shutdownDone
	return exitOK
}

func serveListener(srv *http.Server, tlsEnabled bool) error {
	if tlsEnabled {
		return srv.ListenAndServeTLS("", "")
	}
	return srv.ListenAndServe()
}

func runStdioBridge(args []string) {
	fs := flag.NewFlagSet("stdio", flag.ExitOnError)
	upstreamURL := fs.String("upstream", "", "upstream MCP server URL")
	_ = fs.Parse(args)
	if *upstreamURL == "" {
		fmt.Fprintln(os.Stderr, "mcpgw stdio: --upstream required")
		os.Exit(64)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := stdiobridge.Run(ctx, os.Stdin, os.Stdout, *upstreamURL); err != nil {
		fmt.Fprintln(os.Stderr, "stdio bridge:", err)
		os.Exit(70)
	}
}

// newCIMDFetcher returns a CIMDFetcher when CIMD is enabled, else nil.
// CIMD failures are non-fatal at runtime: request enrichment has a bounded
// wait, then proceeds with the audit name omitted. We don't prime-check at
// startup because client metadata URLs come from verified tokens.
func newCIMDFetcher(cfg config.CIMDConfig) *oauth.CIMDFetcher {
	if !cfg.Enabled {
		return nil
	}
	return oauth.NewCIMDFetcher(oauth.CIMDConfig{
		Timeout:      cfg.Timeout,
		MaxBodyBytes: cfg.MaxBodyBytes,
		CacheTTL:     cfg.CacheTTL,
	})
}

// newOAuthVerifier returns a primed Verifier when OAuth is enabled, or nil.
// Returns an error if JWKS prime fails — operators should know at startup
// that the IdP is unreachable, not at first request.
// ctx should be the server's run-context so the cache refresh goroutine
// stops cleanly when the process shuts down.
func newOAuthVerifier(ctx context.Context, cfg config.OAuthConfig, principalClaim, groupsClaim string) (*oauth.Verifier, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	return oauth.NewVerifier(ctx, oauth.Config{
		Issuer:         cfg.Issuer,
		Audience:       cfg.Audience,
		JWKSURL:        cfg.JWKSURL,
		RequiredScopes: cfg.RequiredScopes,
		JWKSCacheTTL:   cfg.JWKSCacheTTL,
		Leeway:         cfg.Leeway,
		PrincipalClaim: principalClaim,
		GroupsClaim:    groupsClaim,
	})
}

// schemeFor returns "https" when TLS is enabled, "http" otherwise.
func schemeFor(cfg *config.Config) string {
	if cfg.TLS.Enabled() {
		return "https"
	}
	return "http"
}

// publicResourceURL derives the canonical resource identifier advertised in
// protected-resource metadata. PublicURL config wins; otherwise we construct
// one from cfg.Listen + /mcp.
//
// WARNING: When PublicURL is not configured, the derived URL uses cfg.Listen
// verbatim (e.g. "http://0.0.0.0:7332/mcp"). This is intentional for local
// testing. In production, set auth.oauth.public_url to the externally
// reachable URL so MCP clients can resolve it.
func publicResourceURL(cfg *config.Config) string {
	if cfg.Auth.OAuth.PublicURL != "" {
		return cfg.Auth.OAuth.PublicURL
	}
	return schemeFor(cfg) + "://" + cfg.Listen + "/mcp"
}

// metadataPath returns the URL path for the protected-resource metadata
// document. Defaults to RFC 9728's well-known path when not configured.
func metadataPath(cfg *config.Config) string {
	if p := cfg.Auth.OAuth.MetadataPath; p != "" {
		return p
	}
	return config.DefaultMetadataPath
}

// metadataURL composes the full URL the gateway advertises in WWW-Authenticate.
// Same origin as publicResourceURL, but at the metadata path rather than /mcp.
// Returns empty string when OAuth is disabled.
func metadataURL(cfg *config.Config) string {
	if !cfg.Auth.OAuth.Enabled {
		return ""
	}
	if pu := cfg.Auth.OAuth.PublicURL; pu != "" {
		u, err := url.Parse(pu)
		if err != nil {
			// PublicURL is validated as HTTP/HTTPS at config load — a parse error
			// here is impossible without bypassing validation. Fall back to the
			// raw concat for diagnosability.
			return strings.TrimSuffix(pu, "/mcp") + metadataPath(cfg)
		}
		u.Path = metadataPath(cfg)
		u.RawQuery = ""
		u.Fragment = ""
		return u.String()
	}
	return schemeFor(cfg) + "://" + cfg.Listen + metadataPath(cfg)
}

// shouldWarnPublicURL returns true when OAuth is enabled, no PublicURL is set,
// and the listen address binds on all interfaces (0.0.0.0:PORT or :PORT).
// In that case the metadata document advertises the bind address, which is not
// reachable by external clients. Extracted for unit testing.
func shouldWarnPublicURL(cfg *config.Config) bool {
	if !cfg.Auth.OAuth.Enabled || cfg.Auth.OAuth.PublicURL != "" {
		return false
	}
	return strings.HasPrefix(cfg.Listen, "0.0.0.0:") || strings.HasPrefix(cfg.Listen, ":")
}

// restartOnlyChanges returns the names of config fields that differ between old
// and new but cannot be applied by SIGHUP — the listener, route table, upstream
// map, telemetry exporters, audit file settings, tool-search mode, rate-limit
// store, shutdown timing, trusted proxies, protocol allowlist, task-affinity
// limits, subscription limits, and the startup-fixed auth header/scheme,
// authentication enabled state, mTLS enabled state, and OAuth discovery
// document (enabled, issuer, required_scopes, public_url, metadata_path).
// Policy, auth keys, other OAuth verifier settings, input rate limits, the tool
// index, audit sinks, TLS certs, and the guardrail registry ARE hot-swapped and
// are intentionally excluded. The reload handler surfaces these so an operator
// isn't misled by a bare "config reloaded".
func restartOnlyChanges(old, nw *config.Config) []string {
	var changed []string
	add := func(name string, differs bool) {
		if differs {
			changed = append(changed, name)
		}
	}
	add("listen", old.Listen != nw.Listen)
	add("upstreams", !reflect.DeepEqual(old.Upstreams, nw.Upstreams))
	add("routes", !reflect.DeepEqual(old.Routes, nw.Routes))
	add("default_upstream", old.DefaultUpstream != nw.DefaultUpstream)
	add("tool_search", !reflect.DeepEqual(old.ToolSearch, nw.ToolSearch))
	add("telemetry", !reflect.DeepEqual(old.Telemetry, nw.Telemetry))
	add("audit.path", old.Audit.Path != nw.Audit.Path)
	add("audit.max_size_mb", old.Audit.MaxSizeMB != nw.Audit.MaxSizeMB)
	add("audit.compress_rotated", old.Audit.CompressRotated != nw.Audit.CompressRotated)
	add("max_sse_frame_bytes", old.MaxSSEFrameBytes != nw.MaxSSEFrameBytes)
	add("auth.header", old.Auth.Header != nw.Auth.Header)
	add("auth.scheme", old.Auth.Scheme != nw.Auth.Scheme)
	// Enabling or disabling authentication is a security-mode change. Neither
	// direction is applied on reload: tightening auth can lock out live
	// clients just as disabling it can expose every upstream.
	add("auth.enabled", old.Auth.Enabled != nw.Auth.Enabled)
	// Whether client certificates are required is likewise pinned. Only the
	// client_ca file *contents* (and the cert/key files) are reloadable.
	add("tls.client_ca", (old.TLS.ClientCA != "") != (nw.TLS.ClientCA != ""))
	add("auth.oauth.enabled", old.Auth.OAuth.Enabled != nw.Auth.OAuth.Enabled)
	add("auth.oauth.issuer", old.Auth.OAuth.Issuer != nw.Auth.OAuth.Issuer)
	add("auth.oauth.required_scopes", !reflect.DeepEqual(old.Auth.OAuth.RequiredScopes, nw.Auth.OAuth.RequiredScopes))
	add("auth.oauth.public_url", old.Auth.OAuth.PublicURL != nw.Auth.OAuth.PublicURL)
	add("auth.oauth.metadata_path", old.Auth.OAuth.MetadataPath != nw.Auth.OAuth.MetadataPath)
	add("trusted_proxies", !reflect.DeepEqual(old.TrustedProxies, nw.TrustedProxies))
	add("rate_limit_store", !reflect.DeepEqual(old.RateLimitStore, nw.RateLimitStore))
	add("shutdown", !reflect.DeepEqual(old.Shutdown, nw.Shutdown))
	add("allowed_protocol_versions", !reflect.DeepEqual(old.AllowedProtocolVersions, nw.AllowedProtocolVersions))
	add("task_affinity", !reflect.DeepEqual(old.TaskAffinity, nw.TaskAffinity))
	add("subscriptions", !reflect.DeepEqual(old.Subscriptions, nw.Subscriptions))
	return changed
}

func appliedConfigAfterReload(live, loaded *config.Config) (*config.Config, []string) {
	pending := restartOnlyChanges(live, loaded)
	next := *loaded
	if live.Listen != loaded.Listen {
		next.Listen = live.Listen
	}
	if !reflect.DeepEqual(live.Upstreams, loaded.Upstreams) {
		next.Upstreams = live.Upstreams
	}
	if !reflect.DeepEqual(live.Routes, loaded.Routes) {
		next.Routes = live.Routes
	}
	if live.DefaultUpstream != loaded.DefaultUpstream {
		next.DefaultUpstream = live.DefaultUpstream
	}
	if !reflect.DeepEqual(live.ToolSearch, loaded.ToolSearch) {
		next.ToolSearch = live.ToolSearch
	}
	if !reflect.DeepEqual(live.Telemetry, loaded.Telemetry) {
		next.Telemetry = live.Telemetry
	}
	if live.Audit.Path != loaded.Audit.Path {
		next.Audit.Path = live.Audit.Path
	}
	if live.Audit.MaxSizeMB != loaded.Audit.MaxSizeMB {
		next.Audit.MaxSizeMB = live.Audit.MaxSizeMB
	}
	if live.Audit.CompressRotated != loaded.Audit.CompressRotated {
		next.Audit.CompressRotated = live.Audit.CompressRotated
	}
	if live.MaxSSEFrameBytes != loaded.MaxSSEFrameBytes {
		next.MaxSSEFrameBytes = live.MaxSSEFrameBytes
	}
	if live.Auth.Header != loaded.Auth.Header {
		next.Auth.Header = live.Auth.Header
	}
	if live.Auth.Scheme != loaded.Auth.Scheme {
		next.Auth.Scheme = live.Auth.Scheme
	}
	// Preserve the active security mode. A reload may rotate keys, but it may
	// not switch authentication or mTLS on or off: an operator who deploys a
	// config with `auth.enabled: false` by mistake must not silently expose the
	// gateway until the process is restarted. When such a reload also drops the
	// key set, keep the live keys so the pinned-enabled gateway stays usable.
	if live.Auth.Enabled != loaded.Auth.Enabled {
		next.Auth.Enabled = live.Auth.Enabled
		if live.Auth.Enabled && len(loaded.Auth.Keys) == 0 {
			next.Auth.Keys = live.Auth.Keys
		}
	}
	if (live.TLS.ClientCA != "") != (loaded.TLS.ClientCA != "") {
		next.TLS.ClientCA = live.TLS.ClientCA
	}
	if live.Auth.OAuth.Enabled != loaded.Auth.OAuth.Enabled {
		next.Auth.OAuth.Enabled = live.Auth.OAuth.Enabled
		if !next.Auth.OAuth.Enabled && next.Auth.Enabled && len(next.Auth.Keys) == 0 {
			next.Auth.Keys = live.Auth.Keys
		}
	}
	if live.Auth.OAuth.Issuer != loaded.Auth.OAuth.Issuer {
		next.Auth.OAuth.Issuer = live.Auth.OAuth.Issuer
	}
	if !reflect.DeepEqual(live.Auth.OAuth.RequiredScopes, loaded.Auth.OAuth.RequiredScopes) {
		next.Auth.OAuth.RequiredScopes = live.Auth.OAuth.RequiredScopes
	}
	if live.Auth.OAuth.PublicURL != loaded.Auth.OAuth.PublicURL {
		next.Auth.OAuth.PublicURL = live.Auth.OAuth.PublicURL
	}
	if live.Auth.OAuth.MetadataPath != loaded.Auth.OAuth.MetadataPath {
		next.Auth.OAuth.MetadataPath = live.Auth.OAuth.MetadataPath
	}
	if !reflect.DeepEqual(live.TrustedProxies, loaded.TrustedProxies) {
		next.TrustedProxies = live.TrustedProxies
	}
	if !reflect.DeepEqual(live.RateLimitStore, loaded.RateLimitStore) {
		next.RateLimitStore = live.RateLimitStore
	}
	if !reflect.DeepEqual(live.Shutdown, loaded.Shutdown) {
		next.Shutdown = live.Shutdown
	}
	if !reflect.DeepEqual(live.AllowedProtocolVersions, loaded.AllowedProtocolVersions) {
		next.AllowedProtocolVersions = live.AllowedProtocolVersions
	}
	if !reflect.DeepEqual(live.TaskAffinity, loaded.TaskAffinity) {
		next.TaskAffinity = live.TaskAffinity
	}
	if !reflect.DeepEqual(live.Subscriptions, loaded.Subscriptions) {
		next.Subscriptions = live.Subscriptions
	}
	return &next, pending
}

type dropReporter interface {
	DroppedRecords() uint64
}

// auditSinkReadiness retains the process-lifetime drop total when a SIGHUP
// replaces the active sink manager. Compliance alerts must not reset merely
// because delivery configuration was reloaded.
type auditSinkReadiness struct {
	retired  uint64
	retiring []dropReporter
	active   dropReporter
}

func (s *auditSinkReadiness) total() uint64 {
	if s == nil {
		return 0
	}
	total := s.retired
	for _, r := range s.retiring {
		total += r.DroppedRecords()
	}
	if s.active != nil {
		total += s.active.DroppedRecords()
	}
	return total
}

func (s *auditSinkReadiness) withActive(next dropReporter) *auditSinkReadiness {
	retiring := append([]dropReporter(nil), s.retiring...)
	if s.active != nil {
		retiring = append(retiring, s.active)
	}
	return (&auditSinkReadiness{retired: s.retired, retiring: retiring, active: next}).compact()
}

// compact folds only completed retirement into stable scalar accounting. A
// timed-out shutdown remains live until its final cancellation/requeue finishes.
func (s *auditSinkReadiness) compact() *auditSinkReadiness {
	next := &auditSinkReadiness{retired: s.retired, active: s.active}
	for _, r := range s.retiring {
		if retiring, ok := r.(interface{ ShutdownDone() <-chan struct{} }); ok {
			select {
			case <-retiring.ShutdownDone():
				next.retired += r.DroppedRecords()
				continue
			default:
			}
		}
		next.retiring = append(next.retiring, r)
	}
	return next
}

// One watcher per unfinished retirement releases its manager as soon as final
// accounting stabilizes, even if there are no further config reloads.
func watchAuditRetirement(state *atomic.Pointer[auditSinkReadiness], done <-chan struct{}) {
	compact := func() {
		for {
			current := state.Load()
			if state.CompareAndSwap(current, current.compact()) {
				return
			}
		}
	}
	select {
	case <-done:
		compact()
	default:
		go func() { <-done; compact() }()
	}
}

func writeReadyz(w http.ResponseWriter, draining bool, pending []string, auditSinkDropped uint64) {
	w.Header().Set("Cache-Control", "no-store")
	if draining {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	body := map[string]any{"status": "ok"}
	if len(pending) > 0 {
		body["restart_pending"] = pending
	}
	if auditSinkDropped > 0 {
		body["audit_sink_dropped_records"] = auditSinkDropped
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(body)
}

// writeReadyzForRequest applies the unauthenticated-detail policy before
// rendering readiness. Changed-config field names and audit drop counts are
// operational recon signals, so they are included only for same-host callers;
// remote probes still receive the authoritative status code and {"status":"ok"}.
func writeReadyzForRequest(w http.ResponseWriter, r *http.Request, draining bool, pending []string, auditSinkDropped uint64) {
	if !requestIsLoopback(r) {
		pending, auditSinkDropped = nil, 0
	}
	writeReadyz(w, draining, pending, auditSinkDropped)
}

// requestIsLoopback reports whether the connection came from this host. Used
// to decide whether unauthenticated /readyz may include diagnostic detail; it
// deliberately does not consult X-Forwarded-For, which a caller can forge.
func requestIsLoopback(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// newGatewayServer builds the gateway's http.Server with DoS-hardening
// timeouts (SEC-7):
//   - ReadHeaderTimeout / ReadTimeout bound slow-header and slow-body attacks;
//     30s is generous for a 16 MiB JSON-RPC body over a slow link.
//   - IdleTimeout reaps idle keep-alive connections (connection-hold DoS).
//
// WriteTimeout is deliberately left zero: POST /mcp streams long-lived SSE
// responses and a write deadline would truncate them mid-stream. Per-response
// write deadlines (for the non-streaming endpoints) can be added later via
// http.ResponseController if needed.
func newGatewayServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
}

// listenIsExposed reports whether the bind address is reachable beyond the
// local host — i.e. anything other than a loopback address. A wildcard bind
// (0.0.0.0, ::, or an empty host) or a specific non-loopback interface counts
// as exposed. Used to warn when the gateway listens publicly with auth off.
func listenIsExposed(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		// Unparseable — treat conservatively as exposed so we err toward warning.
		return true
	}
	if host == "" {
		return true // ":7332" binds all interfaces
	}
	if host == "localhost" {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		// A hostname we can't classify offline — assume exposed.
		return true
	}
	if ip.IsUnspecified() {
		return true // 0.0.0.0 or ::
	}
	return !ip.IsLoopback()
}

func newAuthStore(c config.AuthConfig) (*auth.KeyStore, error) {
	if !c.Enabled {
		return nil, nil
	}
	return auth.NewStore(authKeys(c.Keys), time.Minute)
}

func authKeys(keys []config.AuthKey) []auth.KeyConfig {
	out := make([]auth.KeyConfig, 0, len(keys))
	for _, k := range keys {
		out = append(out, auth.KeyConfig{
			ID:        k.ID,
			Hash:      k.Hash,
			Scopes:    append([]string(nil), k.Scopes...),
			ExpiresAt: k.ExpiresAt,
		})
	}
	return out
}

// newToolIndexAndRefresher returns (nil, no-op) when tool_search is disabled or
// in passthrough mode. In synthesize mode it returns a primed index and a cancel
// function that stops the background refresh goroutine. The index is populated
// immediately by RefreshOnce inside Start — requests that arrive before the
// first refresh complete will see an empty index and receive an empty search
// result, which is safe.
func newToolIndexAndRefresher(ctx context.Context, cfg *config.Config) (*toolindex.Index, func()) {
	if !cfg.ToolSearch.Enabled || cfg.ToolSearch.Mode != "synthesize" {
		return nil, func() {}
	}
	idx := toolindex.New()
	specs := make([]toolindex.UpstreamSpec, len(cfg.Upstreams))
	for i, u := range cfg.Upstreams {
		specs[i] = toolindex.UpstreamSpec{Name: u.Name, URL: u.URL}
	}
	r := toolindex.NewRefresher(idx, specs, cfg.ToolSearch.RefreshInterval)
	cancel := r.Start(ctx)
	return idx, cancel
}
