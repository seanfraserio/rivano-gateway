package main

import (
	"context"
	"fmt"

	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/guardrail"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
	"github.com/seanfraserio/rivano-gateway/internal/proxy"
	"github.com/seanfraserio/rivano-gateway/internal/ratelimit"
	"github.com/seanfraserio/rivano-gateway/internal/toolindex"
)

// stageProxyRuntime creates an unpublished generation from the effective
// (restart-only fields already frozen) config. The caller owns cleanup until
// SwapRuntime transfers it to the handler. Failed staging cancels its workers
// here, without affecting the live generation or shared rate-limit store.
func stageProxyRuntime(stageCtx, lifetimeCtx context.Context, cfg *config.Config, store ratelimit.Store) (proxy.Runtime, func(), error) {
	return stageProxyRuntimeWithToolIndex(stageCtx, lifetimeCtx, cfg, store, nil)
}

// stageProxyRuntimeWithToolIndex stages a new runtime generation while reusing
// an existing process-lifetime ToolIndex when provided (both upstreams and
// tool_search are restart-only, so SIGHUP reloads must not wipe the live index).
func stageProxyRuntimeWithToolIndex(stageCtx, lifetimeCtx context.Context, cfg *config.Config, store ratelimit.Store, existingToolIndex *toolindex.Index) (proxy.Runtime, func(), error) {
	return stageProxyRuntimeWithStores(stageCtx, lifetimeCtx, cfg, store, nil, existingToolIndex)
}

// stageProxyRuntimeWithStores stages a new runtime generation with explicit
// policy and input rate-limit stores. When inputStore is nil and policyStore is
// a *ratelimit.MemoryStore, InputLimiter keeps its own isolated MemoryStore so
// unauthenticated IP floods cannot evict authenticated policy buckets.
func stageProxyRuntimeWithStores(stageCtx, lifetimeCtx context.Context, cfg *config.Config, policyStore, inputStore ratelimit.Store, existingToolIndex *toolindex.Index) (proxy.Runtime, func(), error) {
	workerCtx, cancel := context.WithCancel(lifetimeCtx)
	stopCancellation := context.AfterFunc(stageCtx, cancel)
	defer stopCancellation()
	ready := false
	defer func() {
		if !ready {
			cancel()
		}
	}()
	var next proxy.Runtime
	var err error
	next.Engine, err = policy.NewEngineWithPolicy(cfg.Policy)
	if err != nil {
		return next, nil, fmt.Errorf("policy compile: %w", err)
	}
	next.Engine.UseRateLimitStore(policyStore)
	next.AuthStore, err = newAuthStore(cfg.Auth)
	if err != nil {
		return next, nil, fmt.Errorf("auth setup: %w", err)
	}
	next.InputLimiter = proxy.NewInputLimiter(cfg.InputRateLimit)
	if inputStore != nil {
		next.InputLimiter.UseStore(inputStore)
	} else if _, isMem := policyStore.(*ratelimit.MemoryStore); !isMem {
		next.InputLimiter.UseStore(policyStore)
	}
	next.OAuthVerifier, err = newOAuthVerifier(workerCtx, cfg.Auth.OAuth, cfg.Identity.PrincipalClaim, cfg.Identity.GroupsClaim)
	if err != nil {
		return next, nil, fmt.Errorf("oauth setup: %w", err)
	}
	next.Guardrails, err = guardrail.NewRegistry(cfg.Guardrails)
	if err != nil {
		return next, nil, fmt.Errorf("guardrail setup: %w", err)
	}
	next.CIMDFetcher = newCIMDFetcher(cfg.Auth.OAuth.CIMD)
	// Empty (key unset) makes the handler fall back to its process-lifetime
	// random key, so reloading a keyless config keeps live sessions.
	next.SessionBindingKey = []byte(cfg.SessionBindingKey)
	if existingToolIndex != nil {
		next.ToolIndex = existingToolIndex
	} else {
		next.ToolIndex, _ = newToolIndexAndRefresher(workerCtx, cfg)
	}
	if err := stageCtx.Err(); err != nil {
		return next, nil, err
	}
	if err := workerCtx.Err(); err != nil {
		return next, nil, err
	}
	ready = true
	return next, cancel, nil
}
