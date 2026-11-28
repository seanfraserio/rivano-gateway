package proxy

import (
	"github.com/seanfraserio/rivano-gateway/internal/auth"
	"github.com/seanfraserio/rivano-gateway/internal/guardrail"
	"github.com/seanfraserio/rivano-gateway/internal/oauth"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
	"github.com/seanfraserio/rivano-gateway/internal/toolindex"
)

// Runtime is one coherent generation of reloadable request dependencies.
// Configure these objects before publication; their configuration is immutable
// afterwards. Internally synchronized caches, buckets and indexes may evolve.
type Runtime struct {
	Engine        *policy.Engine
	AuthStore     *auth.KeyStore
	OAuthVerifier *oauth.Verifier
	InputLimiter  *InputLimiter
	CIMDFetcher   *oauth.CIMDFetcher
	Guardrails    *guardrail.Registry
	ToolIndex     *toolindex.Index
	// SessionBindingKey is the HMAC key for Mcp-Session-Id binding. Empty means
	// "use the handler's process-lifetime random key". Changing it invalidates
	// every outstanding session token.
	SessionBindingKey []byte
}

type runtimeSnapshot struct {
	Runtime
	resources *runtimeResources
}

// References include the live publication and each in-flight request. All
// reference changes are protected by Handler.runtimeMu, including acquisition
// from the atomic pointer, so retirement cannot race a request's first retain.
type runtimeResources struct {
	refs    int
	cleanup func()
}

func (h *Handler) acquireRuntime() (*runtimeSnapshot, func()) {
	h.runtimeMu.Lock()
	state := h.runtime.Load()
	if state != nil {
		state.resources.refs++
	}
	h.runtimeMu.Unlock()
	return state, func() {
		if state != nil {
			h.releaseRuntime(state.resources)
		}
	}
}

func (h *Handler) releaseRuntime(resources *runtimeResources) {
	h.runtimeMu.Lock()
	resources.refs--
	var cleanup func()
	if resources.refs == 0 {
		cleanup = resources.cleanup
	}
	h.runtimeMu.Unlock()
	if cleanup != nil {
		cleanup()
	}
}

// SwapRuntime publishes all staged dependencies in one atomic update and takes
// ownership of cleanup for the NEW generation. Cleanup runs exactly once, after
// that generation is retired and its last request returns. Failed staging must
// be cleaned up by the caller without calling SwapRuntime.
func (h *Handler) SwapRuntime(next Runtime, cleanup func()) {
	if len(next.SessionBindingKey) == 0 {
		h.warnGeneratedKey()
	}
	state := &runtimeSnapshot{Runtime: next, resources: &runtimeResources{refs: 1, cleanup: cleanup}}
	h.runtimeMu.Lock()
	previous := h.runtime.Swap(state)
	h.runtimeMu.Unlock()
	if previous != nil {
		h.releaseRuntime(previous.resources)
	}
}

// Close retires the live generation. In-flight requests keep their lease;
// subsequent requests receive 503. The server owner calls Close after draining.
func (h *Handler) Close() {
	h.runtimeMu.Lock()
	previous := h.runtime.Swap(nil)
	h.runtimeMu.Unlock()
	if previous != nil {
		h.releaseRuntime(previous.resources)
	}
}

// Individual swaps support tests/tooling. They copy the complete snapshot and
// retain its resource ownership; production reload must use SwapRuntime so
// related configuration never becomes visible in separate steps.
func (h *Handler) updateRuntime(update func(*Runtime)) {
	h.runtimeMu.Lock()
	defer h.runtimeMu.Unlock()
	current := h.runtime.Load()
	if current == nil {
		return
	}
	next := *current
	update(&next.Runtime)
	h.runtime.Store(&next)
}

func (h *Handler) SwapEngine(e *policy.Engine) { h.updateRuntime(func(r *Runtime) { r.Engine = e }) }
func (h *Handler) SwapGuardrails(g *guardrail.Registry) {
	h.updateRuntime(func(r *Runtime) { r.Guardrails = g })
}
func (h *Handler) SwapAuthStore(s *auth.KeyStore) {
	h.updateRuntime(func(r *Runtime) { r.AuthStore = s })
}
func (h *Handler) SwapOAuthVerifier(v *oauth.Verifier) {
	h.updateRuntime(func(r *Runtime) { r.OAuthVerifier = v })
}
func (h *Handler) SwapCIMDFetcher(f *oauth.CIMDFetcher) {
	h.updateRuntime(func(r *Runtime) { r.CIMDFetcher = f })
}
func (h *Handler) SwapInputLimiter(l *InputLimiter) {
	h.updateRuntime(func(r *Runtime) { r.InputLimiter = l })
}

// ToolSearchMode remains restart-only.
func (h *Handler) SwapToolIndex(i *toolindex.Index) {
	h.updateRuntime(func(r *Runtime) { r.ToolIndex = i })
}

// SwapSessionBindingKey replaces the session-binding key. nil/empty selects the
// handler's process-lifetime random key.
func (h *Handler) SwapSessionBindingKey(key []byte) {
	if len(key) == 0 {
		h.warnGeneratedKey()
	}
	h.updateRuntime(func(r *Runtime) { r.SessionBindingKey = key })
}
