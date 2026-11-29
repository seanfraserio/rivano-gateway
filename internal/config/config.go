package config

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/auth"
	"github.com/seanfraserio/rivano-gateway/internal/netsec"
	"gopkg.in/yaml.v3"
)

type Config struct {
	Listen string    `yaml:"listen"`
	TLS    TLSConfig `yaml:"tls,omitempty"`
	// InputRateLimit protects the gateway before body read, auth, parse, and
	// policy evaluation. It is independent from policy action: rate_limit.
	InputRateLimit InputRateLimitConfig `yaml:"input_rate_limit,omitempty"`
	Upstreams      []Upstream           `yaml:"upstreams"`
	Routes         []Route              `yaml:"routes"`
	// DefaultUpstream catches MCP methods that have no tool name —
	// `initialize`, `tools/list`, `resources/list`, `prompts/list`, etc.
	// Without it, spec-compliant clients fail at the initialize handshake
	// because no tool-prefix route can match a tool-less request. Single
	// upstream only in v1; multi-upstream tools/list aggregation is v1.1.
	DefaultUpstream string           `yaml:"default_upstream,omitempty"`
	Auth            AuthConfig       `yaml:"auth,omitempty"`
	Identity        IdentityConfig   `yaml:"identity,omitempty"`
	Policy          PolicyConfig     `yaml:"policy"`
	Telemetry       TelemetryConfig  `yaml:"telemetry"`
	Audit           AuditConfig      `yaml:"audit"`
	ToolSearch      ToolSearchConfig `yaml:"tool_search,omitempty"`
	// MaxSSEFrameBytes caps the data bytes of a single SSE response frame from
	// an upstream. 0 (omitted) → 1 MiB default. Raise it for upstreams that emit
	// large streamed payloads; an oversize frame truncates the stream and is
	// reported in the audit log as error_kind=sse_truncated.
	MaxSSEFrameBytes int `yaml:"max_sse_frame_bytes,omitempty"`
	// AllowedProtocolVersions restricts which MCP revisions clients may declare
	// (via _meta or the MCP-Protocol-Version header). Empty (omitted) → all
	// versions pass. Requests declaring a version outside the list are rejected
	// with -32022; requests declaring no version always pass.
	AllowedProtocolVersions []string `yaml:"allowed_protocol_versions,omitempty"`
	// TrustedProxies lists reverse-proxy CIDRs whose Forwarded or
	// X-Forwarded-For headers may supply the client IP used for pre-auth and
	// anonymous rate-limit buckets. Headers from all other peers are ignored.
	TrustedProxies []string             `yaml:"trusted_proxies,omitempty"`
	RateLimitStore RateLimitStoreConfig `yaml:"rate_limit_store,omitempty"`
	// Guardrails names outbound guardrail webhook endpoints. Policy rules with
	// action: guardrail reference one of these by name; the proxy resolves the
	// name to a client. Validated fail-closed (see validateGuardrails).
	Guardrails    []GuardrailEndpoint `yaml:"guardrails,omitempty"`
	Shutdown      ShutdownConfig      `yaml:"shutdown,omitempty"`
	TaskAffinity  TaskAffinityConfig  `yaml:"task_affinity,omitempty"`
	Subscriptions SubscriptionsConfig `yaml:"subscriptions,omitempty"`
	// SessionBindingKey is the HMAC key that binds Mcp-Session-Id values to the
	// authenticated caller and the upstream that minted them (see
	// docs/explanation/session-binding.md). Supports ${ENV} expansion. When
	// omitted the proxy generates a random per-process key, so sessions do not
	// survive restarts and replicas do not share them. Minimum
	// MinSessionBindingKeyBytes bytes after expansion. Hot-reloadable; changing
	// it invalidates every live session.
	SessionBindingKey string `yaml:"session_binding_key,omitempty"`
}

// MinSessionBindingKeyBytes is the minimum length of session_binding_key.
const MinSessionBindingKeyBytes = 32

// SubscriptionsConfig tunes governance of subscriptions/listen (2026-07-28):
// the single long-lived POST-response stream that replaced the HTTP GET
// endpoint and resources/subscribe. These streams share the per-frame policy
// path with ordinary SSE responses but need different lifetime bounds — the
// 10k frame cap that protects request streams would kill a healthy
// subscription channel, and the 60s upstream client timeout would sever it.
// Zero values mean "use the proxy default" — proxy.NewHandler is the single
// owner of the default constants (1,000,000 frames / 5m idle).
type SubscriptionsConfig struct {
	MaxFrames int `yaml:"max_frames,omitempty"`
	// IdleTimeout cuts a listen stream when no frame arrives for this long —
	// the listen path has no overall client timeout, so this is the only
	// bound on a silent-but-open upstream connection.
	IdleTimeout time.Duration `yaml:"idle_timeout,omitempty"`
}

// TaskAffinityConfig bounds the task-handle → upstream affinity map (MCP
// Tasks extension, SEP-2663) that pins tasks/get|update|cancel to the
// upstream that minted the handle. Affinity is best-effort: an evicted or
// expired handle falls back to default_upstream, the pre-affinity behavior.
// The map is bypassed entirely for single-upstream deployments. Zero values
// mean "use the proxy default" (16384 entries / 24h), owned by
// proxy.NewHandler.
type TaskAffinityConfig struct {
	MaxEntries int           `yaml:"max_entries,omitempty"`
	TTL        time.Duration `yaml:"ttl,omitempty"`
}

// RateLimitStoreConfig selects the backend shared by BOTH policy rate_limit
// rules and the gateway input_rate_limit. Default (in_memory) keeps per-process
// buckets; redis shares buckets across replicas so a multi-replica deployment
// enforces one global limit instead of N×.
type RateLimitStoreConfig struct {
	Type             string            `yaml:"type,omitempty"` // "" / "in_memory" (default) | "redis"
	URL              string            `yaml:"url,omitempty"`
	KeyPrefix        string            `yaml:"key_prefix,omitempty"`
	OperationTimeout time.Duration     `yaml:"operation_timeout,omitempty"`
	FailOpen         *bool             `yaml:"fail_open,omitempty"` // default false
	TLS              RateLimitStoreTLS `yaml:"tls,omitempty"`
}

type RateLimitStoreTLS struct {
	Enabled bool   `yaml:"enabled,omitempty"`
	CAFile  string `yaml:"ca_file,omitempty"`
}

// IsRedis reports whether the redis backend is selected.
func (c RateLimitStoreConfig) IsRedis() bool { return c.Type == "redis" }

// EffectiveFailOpen returns the fail-open policy, defaulting to false so a
// shared-store outage cannot silently disable a configured security control.
// Operators who prefer availability over enforcement can opt in explicitly.
func (c RateLimitStoreConfig) EffectiveFailOpen() bool {
	return c.FailOpen != nil && *c.FailOpen
}

// GuardrailEndpoint configures one outbound guardrail webhook. Modeled on
// RateLimitStoreConfig: short timeout, fail-closed default, optional TLS.
type GuardrailEndpoint struct {
	Name     string            `yaml:"name"`
	URL      string            `yaml:"url"`
	Timeout  time.Duration     `yaml:"timeout,omitempty"`
	FailOpen *bool             `yaml:"fail_open,omitempty"` // default false
	Headers  map[string]string `yaml:"headers,omitempty"`
	TLS      ClientTLSConfig   `yaml:"tls,omitempty"`
	Breaker  GuardrailBreaker  `yaml:"breaker,omitempty"`
	// MaxBodyBytes caps the envelope this endpoint will be sent. Nil applies
	// DefaultGuardrailMaxBody; an explicit 0 removes the separate cap, leaving
	// only the gateway's 16 MiB inbound limit. A body over the cap is never
	// truncated — a guardrail that verdicts on a partial envelope approves
	// content it never saw — so it is treated as a callout failure and takes
	// the endpoint's fail posture.
	MaxBodyBytes *int64 `yaml:"max_body_bytes,omitempty"`
}

// EffectiveMaxBodyBytes returns the outbound body cap, defaulting when unset.
// Zero means no separate cap.
func (g GuardrailEndpoint) EffectiveMaxBodyBytes() int64 {
	if g.MaxBodyBytes == nil {
		return DefaultGuardrailMaxBody
	}
	return *g.MaxBodyBytes
}

// GuardrailBreaker tunes the per-endpoint circuit breaker. The callout is
// synchronous on the request hot path, so a sick endpoint otherwise costs every
// matched request its full Timeout before the fail posture applies. After
// FailureThreshold consecutive failures the breaker opens and calls
// short-circuit for OpenDuration, applying the same fail posture immediately;
// one probe is then admitted to test recovery.
//
// The breaker is decision-preserving: a short-circuited call yields exactly what
// an attempted-and-failed call would (deny, or allow with verdict
// error_failopen when fail_open is set), so it trades no enforcement for the
// latency and load it saves.
type GuardrailBreaker struct {
	// FailureThreshold is the number of consecutive callout failures that opens
	// the breaker. Nil applies DefaultGuardrailBreakerThreshold; an explicit 0
	// disables the breaker (every call attempts the endpoint).
	FailureThreshold *int `yaml:"failure_threshold,omitempty"`
	// OpenDuration is how long an open breaker short-circuits before admitting
	// a probe. Zero applies DefaultGuardrailBreakerOpen.
	OpenDuration time.Duration `yaml:"open_duration,omitempty"`
}

// EffectiveFailureThreshold returns the configured threshold, defaulting when
// unset. Zero means the operator disabled the breaker.
func (b GuardrailBreaker) EffectiveFailureThreshold() int {
	if b.FailureThreshold == nil {
		return DefaultGuardrailBreakerThreshold
	}
	return *b.FailureThreshold
}

// EffectiveOpenDuration returns the configured open window, defaulting when
// unset. Validation applies the same default at load; this repeats it so a
// programmatically-built endpoint cannot get a zero-length open state.
func (b GuardrailBreaker) EffectiveOpenDuration() time.Duration {
	if b.OpenDuration <= 0 {
		return DefaultGuardrailBreakerOpen
	}
	return b.OpenDuration
}

// ClientTLSConfig is the shared outbound TLS block for operator-configured
// egresses (guardrail webhooks, Kafka brokers, audit webhooks). It carries a
// custom CA bundle, an optional mutual-TLS client key pair, and a dev-only
// skip-verify escape hatch.
type ClientTLSConfig struct {
	Enabled    bool   `yaml:"enabled,omitempty"`
	CAFile     string `yaml:"ca_file,omitempty"`
	CertFile   string `yaml:"cert_file,omitempty"`
	KeyFile    string `yaml:"key_file,omitempty"`
	SkipVerify bool   `yaml:"skip_verify,omitempty"`
}

// TLSOptions converts c into the transport-layer netsec.TLSOptions shape.
func (c ClientTLSConfig) TLSOptions() netsec.TLSOptions {
	return netsec.TLSOptions{
		Enabled:    c.Enabled,
		CAFile:     c.CAFile,
		CertFile:   c.CertFile,
		KeyFile:    c.KeyFile,
		SkipVerify: c.SkipVerify,
	}
}

// Configured reports whether any outbound TLS knob is enabled or set.
func (c ClientTLSConfig) Configured() bool {
	return c.TLSOptions().Configured()
}

// EffectiveFailOpen returns the fail posture, defaulting to false so a
// guardrail outage cannot silently disable a configured security control.
func (g GuardrailEndpoint) EffectiveFailOpen() bool {
	return g.FailOpen != nil && *g.FailOpen
}

// Guardrail calls are synchronous on the request hot path, so the per-call
// timeout defaults short (1s) and is capped at 10s.
//
// The breaker defaults tolerate a short blip (5 consecutive failures) before
// opening, then hold open for 5s — long enough to spare a restarting endpoint
// the full request load, short enough that recovery is noticed within a few
// seconds. The open window is capped so a typo (open_duration: 5h) cannot turn
// one blip into a silent multi-hour denial of all matched traffic.
//
// The outbound body cap defaults well below the gateway's 16 MiB inbound limit:
// the callout is synchronous inside a 1s budget, so shipping a multi-megabyte
// envelope is a guaranteed timeout that spends the bandwidth first. 1 MiB is
// far above any realistic JSON-RPC tool call and keeps the webhook's exposure
// bounded — it is the first feature that ships bodies off-box.
const (
	DefaultGuardrailTimeout          = time.Second
	MaxGuardrailTimeout              = 10 * time.Second
	DefaultGuardrailBreakerThreshold = 5
	DefaultGuardrailBreakerOpen      = 5 * time.Second
	MaxGuardrailBreakerOpen          = 5 * time.Minute
	DefaultGuardrailMaxBody          = 1 << 20 // 1 MiB
)

// ShutdownConfig tunes the two-stage graceful drain on SIGTERM/SIGINT.
//
// Stage 1: /readyz immediately returns 503 so the load balancer stops routing
// new traffic; the gateway waits DrainSignalWindow for the LB to observe that.
// Stage 2: the server stops accepting and drains in-flight requests for up to
// Grace (important for long-lived SSE responses).
//
// Defaults preserve pre-v0.6.0 behavior: Grace 30s, DrainSignalWindow 0 (no
// added latency). Operators behind a load balancer should set DrainSignalWindow
// to a few seconds and ensure terminationGracePeriodSeconds ≥ Grace +
// DrainSignalWindow + headroom so the orchestrator does not SIGKILL mid-drain.
type ShutdownConfig struct {
	Grace             time.Duration `yaml:"grace,omitempty"`
	DrainSignalWindow time.Duration `yaml:"drain_signal_window,omitempty"`
}

// DefaultShutdownGrace preserves the historical hardcoded 30s drain deadline.
const DefaultShutdownGrace = 30 * time.Second

// ToolSearchConfig controls the tool-search synthesis feature.
// When mode is "synthesize", the gateway intercepts tools/list and returns a
// single virtual mcp_search tool, and resolves tools/call mcp_search against
// an index populated by the toolindex Refresher. All other methods continue
// to upstream unchanged. Default mode "passthrough" preserves prior behavior.
type ToolSearchConfig struct {
	Enabled         bool          `yaml:"enabled"`
	Mode            string        `yaml:"mode"` // "passthrough" (default) | "synthesize"
	RefreshInterval time.Duration `yaml:"refresh_interval,omitempty"`
	MaxResults      int           `yaml:"max_results,omitempty"`
}

type TLSConfig struct {
	CertFile string `yaml:"cert_file,omitempty"`
	KeyFile  string `yaml:"key_file,omitempty"`
	ClientCA string `yaml:"client_ca,omitempty"`
}

func (t TLSConfig) Enabled() bool {
	return t.CertFile != "" || t.KeyFile != "" || t.ClientCA != ""
}

type InputRateLimitConfig struct {
	Enabled           bool    `yaml:"enabled"`
	RequestsPerSecond float64 `yaml:"requests_per_second,omitempty"`
	Burst             int     `yaml:"burst,omitempty"`
}

type Upstream struct {
	Name string `yaml:"name"`
	URL  string `yaml:"url"`
}

type Route struct {
	Match    Match  `yaml:"match"`
	Upstream string `yaml:"upstream"`
}

type Match struct {
	ToolPrefix string   `yaml:"tool_prefix"`
	ToolName   string   `yaml:"tool_name"`
	ToolGlob   string   `yaml:"tool_glob,omitempty"`
	ToolRegex  string   `yaml:"tool_regex,omitempty"`
	ToolNameIn []string `yaml:"tool_name_in,omitempty"`

	// Method matches the JSON-RPC method exactly. Useful for governing
	// non-tool methods like elicitation/create or sampling/createMessage.
	// Empty matches any method.
	Method string `yaml:"method,omitempty"`

	// Direction restricts matching to one stream direction:
	//   "" (default)            — any direction
	//   "client_to_server"      — inbound requests (the existing flow)
	//   "server_to_client"      — SSE-streamed messages from upstream
	Direction string `yaml:"direction,omitempty"`

	// ResultType matches the result.resultType of a response ("input_required"
	// is the only supported value). Under the 2026-07-28 dialect,
	// input_required results replaced server-initiated elicitation/sampling/
	// roots requests (MRTR), so this is the stateless-dialect counterpart of
	// `method: elicitation/create` rules. Requires direction: server_to_client.
	ResultType string `yaml:"result_type,omitempty"`

	// Claims restricts matching to callers whose verified OAuth identity
	// satisfies the listed claim conditions. Evaluated AFTER tool/method/
	// direction match, and only against a non-nil identity - a claims block
	// never matches an unauthenticated or API-key caller (fail-closed).
	Claims ClaimMatch `yaml:"claims,omitempty"`

	toolNameInSet bool
}

// ClaimMatch expresses identity-claim conditions for a policy rule. All set
// conditions AND together. An empty/omitted list is no constraint.
type ClaimMatch struct {
	Groups    []string `yaml:"groups,omitempty"`     // caller is in ALL listed groups (AND)
	GroupsIn  []string `yaml:"groups_in,omitempty"`  // caller is in AT LEAST ONE (ANY)
	ScopesIn  []string `yaml:"scopes_in,omitempty"`  // caller holds AT LEAST ONE scope (ANY)
	SubjectIn []string `yaml:"subject_in,omitempty"` // caller subject is in this set
}

func (c ClaimMatch) isEmpty() bool {
	return len(c.Groups) == 0 && len(c.GroupsIn) == 0 &&
		len(c.ScopesIn) == 0 && len(c.SubjectIn) == 0
}

type PolicyConfig struct {
	DefaultAction string `yaml:"default_action,omitempty"`
	Rules         []Rule `yaml:"rules"`
}

type OAuthConfig struct {
	Enabled        bool          `yaml:"enabled"`
	Issuer         string        `yaml:"issuer"`
	Audience       string        `yaml:"audience"`
	JWKSURL        string        `yaml:"jwks_url"`
	RequiredScopes []string      `yaml:"required_scopes,omitempty"`
	JWKSCacheTTL   time.Duration `yaml:"jwks_cache_ttl,omitempty"`
	Leeway         time.Duration `yaml:"leeway,omitempty"`
	MetadataPath   string        `yaml:"metadata_path,omitempty"`
	PublicURL      string        `yaml:"public_url,omitempty"`
	CIMD           CIMDConfig    `yaml:"cimd,omitempty"`
}

// IdentityConfig controls how the authenticated principal is derived for
// rate-limit and audit keying (SEP-2567 session-to-identity re-key).
type IdentityConfig struct {
	// PrincipalClaim is the JWT claim used as the principal for OAuth callers.
	// Default "sub". Common alternatives: "client_id", "azp", "email".
	PrincipalClaim string `yaml:"principal_claim,omitempty"`
	// GroupsClaim is the JWT claim carrying the caller's group memberships,
	// used by when.claims group matchers. Default "groups". Common
	// alternatives: "roles" (Keycloak), "wids"/"groups" (Azure AD).
	GroupsClaim string `yaml:"groups_claim,omitempty"`
}

func (c *Config) applyIdentityDefaults() {
	if c.Identity.PrincipalClaim == "" {
		c.Identity.PrincipalClaim = "sub"
	}
	if c.Identity.GroupsClaim == "" {
		c.Identity.GroupsClaim = "groups"
	}
}

// CIMDConfig controls optional fetching of OAuth 2.1 Client ID Metadata Documents.
// When enabled, the proxy fetches the CIMD doc for any JWT whose client_id is an
// https:// URL and surfaces the resolved client_name in the audit log and trace.
// Fetch errors are silent at runtime. Request enrichment waits only for a small
// fixed budget before proceeding, so a misbehaving endpoint only degrades audit
// richness rather than imposing its full backend timeout on authentication.
type CIMDConfig struct {
	Enabled      bool          `yaml:"enabled"`
	Timeout      time.Duration `yaml:"timeout,omitempty"`
	MaxBodyBytes int64         `yaml:"max_body_bytes,omitempty"`
	CacheTTL     time.Duration `yaml:"cache_ttl,omitempty"`
}

type AuthConfig struct {
	Enabled   bool        `yaml:"enabled"`
	Header    string      `yaml:"header,omitempty"`
	Scheme    string      `yaml:"scheme,omitempty"`
	SchemeSet bool        `yaml:"-"`
	Keys      []AuthKey   `yaml:"keys,omitempty"`
	OAuth     OAuthConfig `yaml:"oauth,omitempty"`
}

type AuthKey struct {
	ID        string    `yaml:"id"`
	Hash      string    `yaml:"hash"`
	Scopes    []string  `yaml:"scopes,omitempty"`
	CreatedAt time.Time `yaml:"created_at,omitempty"`
	ExpiresAt time.Time `yaml:"expires_at,omitempty"`
}

type Rule struct {
	ID              string       `yaml:"id"`
	Action          string       `yaml:"action"` // allow|deny|redact|rate_limit|strip_app|guardrail
	When            Match        `yaml:"when"`
	Redact          []RedactRule `yaml:"redact,omitempty"`
	Guardrail       string       `yaml:"guardrail,omitempty"` // endpoint ref; only valid with action: guardrail
	TokensPerSecond float64      `yaml:"tokens_per_second,omitempty"`
	Burst           int          `yaml:"burst,omitempty"`
}

type RedactRule struct {
	JSONPath    string `yaml:"jsonpath"`
	Regex       string `yaml:"regex"`
	Replacement string `yaml:"replacement"`
}

type TelemetryConfig struct {
	Customer ExporterConfig `yaml:"customer"`
	Operator ExporterConfig `yaml:"operator"`
	// TrustIncomingTraceContext lets a client's _meta traceparent (SEP-414)
	// parent the gateway's span, joining the caller's trace. Default false:
	// otherwise any client can forge trace lineage in the telemetry backend.
	// Gateway→upstream trace injection is independent of this flag.
	TrustIncomingTraceContext bool `yaml:"trust_incoming_trace_context,omitempty"`
}

type ExporterConfig struct {
	Enabled       bool              `yaml:"enabled"`
	Endpoint      string            `yaml:"endpoint"`
	ServiceName   string            `yaml:"service_name"`
	ResourceAttrs map[string]string `yaml:"resource_attrs,omitempty"`
}

type AuditConfig struct {
	Path               string      `yaml:"path"`
	MaxSizeMB          int         `yaml:"max_size_mb"`
	CompressRotated    bool        `yaml:"compress_rotated"`
	CompressRotatedSet bool        `yaml:"-"`
	Sinks              []AuditSink `yaml:"sinks,omitempty"`
}

type AuditSink struct {
	Type              string            `yaml:"type"`
	Bucket            string            `yaml:"bucket,omitempty"`
	Prefix            string            `yaml:"prefix,omitempty"`
	Region            string            `yaml:"region,omitempty"`
	Brokers           []string          `yaml:"brokers,omitempty"`
	Topic             string            `yaml:"topic,omitempty"`
	PartitionStrategy string            `yaml:"partition_strategy,omitempty"`
	PartitionKey      string            `yaml:"partition_key,omitempty"`
	Acks              string            `yaml:"acks,omitempty"`
	Compression       string            `yaml:"compression,omitempty"`
	URL               string            `yaml:"url,omitempty"`
	Method            string            `yaml:"method,omitempty"`
	Headers           map[string]string `yaml:"headers,omitempty"`
	AllowInsecure     bool              `yaml:"allow_insecure,omitempty"`
	FlushInterval     time.Duration     `yaml:"flush_interval,omitempty"`
	// FlushBatchLines/FlushBatchBytes bound one delivery batch. A sink buffers
	// one completed batch plus the one being filled, so memory per sink is up
	// to 2× these limits.
	FlushBatchLines int             `yaml:"flush_batch_lines,omitempty"`
	FlushBatchBytes int             `yaml:"flush_batch_bytes,omitempty"`
	Compress        bool            `yaml:"compress,omitempty"`
	ObjectLock      bool            `yaml:"object_lock,omitempty"`
	RetentionDays   int             `yaml:"retention_days,omitempty"`
	SinkTLS         ClientTLSConfig `yaml:"tls,omitempty"`
	SASL            KafkaSASLConfig `yaml:"sasl,omitempty"`
	Retry           RetryConfig     `yaml:"retry,omitempty"`
}

type KafkaSASLConfig struct {
	Mechanism   string `yaml:"mechanism,omitempty"`
	UsernameEnv string `yaml:"username_env,omitempty"`
	PasswordEnv string `yaml:"password_env,omitempty"`
}

type RetryConfig struct {
	MaxAttempts     int           `yaml:"max_attempts,omitempty"`
	Backoff         string        `yaml:"backoff,omitempty"`
	InitialInterval time.Duration `yaml:"initial_interval,omitempty"`
	MaxInterval     time.Duration `yaml:"max_interval,omitempty"`
}

func rejectUnknownMappingKeys(node *yaml.Node, context string, allowed map[string]bool) error {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		key := node.Content[i].Value
		if !allowed[key] {
			return fmt.Errorf("%s: unknown field %q", context, key)
		}
	}
	return nil
}

func rejectChildMappingKeys(parent *yaml.Node, key, context string, allowed map[string]bool) error {
	child := mappingValue(parent, key)
	if child == nil {
		return nil
	}
	return rejectUnknownMappingKeys(child, context, allowed)
}

func rejectNestedMappingKeys(parent *yaml.Node, key, context string, allowed map[string]bool) error {
	child := mappingValue(parent, key)
	if child == nil {
		return nil
	}
	if child.Kind == yaml.SequenceNode {
		for _, item := range child.Content {
			if err := rejectUnknownMappingKeys(item, context, allowed); err != nil {
				return err
			}
		}
		return nil
	}
	return rejectUnknownMappingKeys(child, context, allowed)
}

func mappingValue(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}

func (m *Match) UnmarshalYAML(value *yaml.Node) error {
	if err := rejectUnknownMappingKeys(value, "match", map[string]bool{
		"tool_prefix": true, "tool_name": true, "tool_glob": true, "tool_regex": true, "tool_name_in": true,
		"method": true, "direction": true, "claims": true, "result_type": true,
	}); err != nil {
		return err
	}
	if err := rejectNestedMappingKeys(value, "claims", "match.claims", map[string]bool{
		"groups": true, "groups_in": true, "scopes_in": true, "subject_in": true,
	}); err != nil {
		return err
	}
	type rawMatch Match
	var raw rawMatch
	if err := value.Decode(&raw); err != nil {
		return err
	}
	*m = Match(raw)
	if value.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(value.Content); i += 2 {
		if value.Content[i].Value == "tool_name_in" {
			m.toolNameInSet = true
			break
		}
	}
	return nil
}

func (a *AuthConfig) UnmarshalYAML(value *yaml.Node) error {
	if err := rejectUnknownMappingKeys(value, "auth", map[string]bool{
		"enabled": true, "header": true, "scheme": true, "keys": true, "oauth": true,
	}); err != nil {
		return err
	}
	if err := rejectNestedMappingKeys(value, "keys", "auth.keys[]", map[string]bool{
		"id": true, "hash": true, "scopes": true, "created_at": true, "expires_at": true,
	}); err != nil {
		return err
	}
	if err := rejectChildMappingKeys(value, "oauth", "auth.oauth", map[string]bool{
		"enabled": true, "issuer": true, "audience": true, "jwks_url": true, "required_scopes": true,
		"jwks_cache_ttl": true, "leeway": true, "metadata_path": true, "public_url": true, "cimd": true,
	}); err != nil {
		return err
	}
	if oauthNode := mappingValue(value, "oauth"); oauthNode != nil {
		if err := rejectChildMappingKeys(oauthNode, "cimd", "auth.oauth.cimd", map[string]bool{
			"enabled": true, "timeout": true, "max_body_bytes": true, "cache_ttl": true,
		}); err != nil {
			return err
		}
	}
	type rawAuthConfig AuthConfig
	var raw rawAuthConfig
	if err := value.Decode(&raw); err != nil {
		return err
	}
	*a = AuthConfig(raw)
	if value.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(value.Content); i += 2 {
		if value.Content[i].Value == "scheme" {
			a.SchemeSet = true
			break
		}
	}
	return nil
}

func (a *AuditConfig) UnmarshalYAML(value *yaml.Node) error {
	if err := rejectUnknownMappingKeys(value, "audit", map[string]bool{
		"path": true, "max_size_mb": true, "compress_rotated": true, "sinks": true,
	}); err != nil {
		return err
	}
	if err := rejectNestedMappingKeys(value, "sinks", "audit.sinks[]", map[string]bool{
		"type": true, "bucket": true, "prefix": true, "region": true, "brokers": true, "topic": true,
		"partition_strategy": true, "partition_key": true, "acks": true, "compression": true, "url": true,
		"method": true, "headers": true, "allow_insecure": true, "flush_interval": true, "flush_batch_lines": true,
		"flush_batch_bytes": true, "compress": true, "object_lock": true, "retention_days": true, "tls": true,
		"sasl": true, "retry": true,
	}); err != nil {
		return err
	}
	if sinksNode := mappingValue(value, "sinks"); sinksNode != nil && sinksNode.Kind == yaml.SequenceNode {
		for _, sinkNode := range sinksNode.Content {
			if err := rejectChildMappingKeys(sinkNode, "tls", "audit.sinks[].tls", map[string]bool{
				"enabled": true, "ca_file": true, "cert_file": true, "key_file": true, "skip_verify": true,
			}); err != nil {
				return err
			}
			if err := rejectChildMappingKeys(sinkNode, "sasl", "audit.sinks[].sasl", map[string]bool{
				"mechanism": true, "username_env": true, "password_env": true,
			}); err != nil {
				return err
			}
			if err := rejectChildMappingKeys(sinkNode, "retry", "audit.sinks[].retry", map[string]bool{
				"max_attempts": true, "backoff": true, "initial_interval": true, "max_interval": true,
			}); err != nil {
				return err
			}
		}
	}
	type rawAuditConfig AuditConfig
	var raw rawAuditConfig
	if err := value.Decode(&raw); err != nil {
		return err
	}
	*a = AuditConfig(raw)
	if value.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(value.Content); i += 2 {
		if value.Content[i].Value == "compress_rotated" {
			a.CompressRotatedSet = true
			break
		}
	}
	return nil
}

func (a AuthConfig) EffectiveHeader() string {
	if a.Header == "" {
		return "Authorization"
	}
	return a.Header
}

func (a AuthConfig) EffectiveScheme() string {
	if !a.SchemeSet && a.Scheme == "" {
		return "Bearer"
	}
	return a.Scheme
}

func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- config path is an operator-provided startup flag, not request input.
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var c Config
	// KnownFields(true) makes misspelled or unsupported top-level/struct keys a
	// hard error instead of a silent no-op, so config typos fail fast at startup
	// and in `mcpgw config validate`/`doctor`. Custom YAML unmarshaler blocks
	// (Match, AuthConfig, AuditConfig and their nested known sub-blocks) perform
	// their own strict key checks before decoding so strictness is preserved.
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse yaml: %w", err)
	}
	c.applyIdentityDefaults()
	// Secure default: when policy.default_action is omitted, default to deny.
	// A security gateway should fail-closed on configuration omission rather
	// than implicitly allow every authenticated caller to reach every upstream
	// tool (M1). Operators who want allow-by-default must set it explicitly.
	if c.Policy.DefaultAction == "" {
		c.Policy.DefaultAction = "deny"
	}
	// Expand ${VAR}/$VAR in rate_limit_store.url so the Redis password can be
	// injected from the environment (e.g. a Kubernetes Secret) instead of being
	// committed into the config/ConfigMap in plaintext. Mirrors the env expansion
	// already done for audit webhook sink headers.
	c.RateLimitStore.URL = os.ExpandEnv(c.RateLimitStore.URL)
	// Same for the session-binding key. A key that was set but expands to
	// nothing (unset env var) is an error, not "unset": silently falling back to
	// a random per-process key would make replicas reject each other's sessions.
	if rawKey := c.SessionBindingKey; rawKey != "" {
		c.SessionBindingKey = os.ExpandEnv(rawKey)
		if c.SessionBindingKey == "" {
			return nil, fmt.Errorf("validate config: session_binding_key is set but expands to an empty value (is the environment variable it references defined?)")
		}
	}
	// Expand ${VAR}/$VAR in guardrail and webhook audit-sink header values once
	// at load time rather than inside Validate(), so repeated Validate() calls
	// are idempotent and cannot re-expand '$' inside already-expanded secrets.
	// A literal '$' in a header value must be escaped as '$$$'.
	for i := range c.Guardrails {
		for k, v := range c.Guardrails[i].Headers {
			c.Guardrails[i].Headers[k] = os.ExpandEnv(v)
		}
	}
	for i := range c.Audit.Sinks {
		if c.Audit.Sinks[i].Type == "webhook" {
			for k, v := range c.Audit.Sinks[i].Headers {
				c.Audit.Sinks[i].Headers[k] = os.ExpandEnv(v)
			}
		}
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("validate config: %w", err)
	}
	return &c, nil
}

// Validate enforces structural invariants that yaml.Unmarshal cannot:
// required fields, no duplicate upstream names, every route references a
// known upstream, every policy rule has a required and unique id, every
// policy rule has a recognised action, and every action: guardrail rule
// references a defined guardrail endpoint.
func (c *Config) Validate() error {
	if c.Listen == "" {
		return fmt.Errorf("listen is required")
	}
	if n := len(c.SessionBindingKey); n != 0 && n < MinSessionBindingKeyBytes {
		return fmt.Errorf("session_binding_key must be at least %d bytes after environment expansion (got %d); use e.g. `openssl rand -base64 32`", MinSessionBindingKeyBytes, n)
	}
	if err := validateTLS(c.TLS); err != nil {
		return err
	}
	if err := validateTelemetry(c.Telemetry); err != nil {
		return err
	}
	if c.MaxSSEFrameBytes < 0 {
		return fmt.Errorf("max_sse_frame_bytes must be >= 0")
	}
	if err := validateInputRateLimit(c.InputRateLimit); err != nil {
		return err
	}
	if err := validateShutdown(&c.Shutdown); err != nil {
		return err
	}
	if err := validateRateLimitStore(c.RateLimitStore); err != nil {
		return err
	}
	if err := validateGuardrails(c.Guardrails); err != nil {
		return err
	}
	if err := validateTrustedProxies(c.TrustedProxies); err != nil {
		return err
	}
	for i, v := range c.AllowedProtocolVersions {
		if v == "" {
			return fmt.Errorf("allowed_protocol_versions[%d] must not be empty", i)
		}
	}
	if c.TaskAffinity.MaxEntries < 0 {
		return fmt.Errorf("task_affinity.max_entries must be >= 0")
	}
	if c.TaskAffinity.TTL < 0 {
		return fmt.Errorf("task_affinity.ttl must be >= 0")
	}
	if c.Subscriptions.MaxFrames < 0 {
		return fmt.Errorf("subscriptions.max_frames must be >= 0")
	}
	if c.Subscriptions.IdleTimeout < 0 {
		return fmt.Errorf("subscriptions.idle_timeout must be >= 0")
	}
	names := map[string]bool{}
	for i, u := range c.Upstreams {
		if u.Name == "" || u.URL == "" {
			return fmt.Errorf("upstream[%d] missing name or url", i)
		}
		if err := validateHTTPURL(u.URL); err != nil {
			return fmt.Errorf("upstream[%d].url: %w", i, err)
		}
		if names[u.Name] {
			return fmt.Errorf("duplicate upstream name: %s", u.Name)
		}
		names[u.Name] = true
	}
	for i, r := range c.Routes {
		if r.Upstream == "" {
			return fmt.Errorf("route[%d] missing upstream field", i)
		}
		if !names[r.Upstream] {
			return fmt.Errorf("route[%d] references unknown upstream %q", i, r.Upstream)
		}
		if err := validateRouteMatch(r.Match); err != nil {
			return fmt.Errorf("route[%d].match: %w", i, err)
		}
	}
	if c.DefaultUpstream != "" && !names[c.DefaultUpstream] {
		return fmt.Errorf("default_upstream references unknown upstream %q", c.DefaultUpstream)
	}
	if err := validateAuth(c.Auth); err != nil {
		return err
	}
	if err := validateAudit(&c.Audit); err != nil {
		return err
	}
	switch c.Policy.DefaultAction {
	case "", "allow", "deny":
	default:
		return fmt.Errorf("policy.default_action invalid value %q", c.Policy.DefaultAction)
	}
	// Rules with action: guardrail delegate the decision to an endpoint from
	// the top-level guardrails: section, referenced by name. validateGuardrails
	// has already run above, so these names are known-valid and unique.
	guardrailNames := map[string]bool{}
	for _, g := range c.Guardrails {
		guardrailNames[g.Name] = true
	}
	ruleIDs := map[string]bool{}
	for i, r := range c.Policy.Rules {
		if r.ID == "" {
			return fmt.Errorf("policy.rules[%d].id is required", i)
		}
		if ruleIDs[r.ID] {
			return fmt.Errorf("duplicate policy rule id %q", r.ID)
		}
		ruleIDs[r.ID] = true
		switch r.Action {
		case "allow", "deny", "redact", "rate_limit", "strip_app", "guardrail":
		default:
			return fmt.Errorf("policy.rules[%d] invalid action %q", i, r.Action)
		}
		if err := validateMatch(r.When); err != nil {
			return fmt.Errorf("policy.rules[%d].when: %w", i, err)
		}
		// v1.1 redact supports optional field-scoped redaction via the
		// `jsonpath` field. When set, the regex is applied only to decoded
		// string values at that path (defeating JSON-escape bypass). When
		// omitted, the regex applies globally over raw body bytes (v1).
		if r.Action == "redact" {
			for j, rd := range r.Redact {
				if rd.Regex == "" {
					return fmt.Errorf("policy.rules[%d].redact[%d]: regex is required", i, j)
				}
				if _, err := regexp.Compile(rd.Regex); err != nil {
					return fmt.Errorf("policy.rules[%d].redact[%d].regex: %w", i, j, err)
				}
				if rd.JSONPath != "" {
					if err := validateJSONPath(rd.JSONPath); err != nil {
						return fmt.Errorf("policy.rules[%d].redact[%d].jsonpath: %w", i, j, err)
					}
				}
			}
		}
		// rate_limit rules require positive tokens_per_second and burst.
		// Without these the token bucket starts empty and never refills,
		// making the rule a silent deny-all — fail fast at config load.
		if r.Action == "rate_limit" {
			if r.TokensPerSecond <= 0 {
				return fmt.Errorf("policy.rules[%d].tokens_per_second must be > 0 for action: rate_limit", i)
			}
			if r.Burst <= 0 {
				return fmt.Errorf("policy.rules[%d].burst must be > 0 for action: rate_limit", i)
			}
		}
		// guardrail rules must name a defined endpoint — a missing or dangling
		// ref would leave the proxy with no client to call at runtime, so it
		// fails closed here. The ref is meaningless on any other action and is
		// rejected rather than silently ignored.
		if r.Action == "guardrail" {
			if r.Guardrail == "" {
				return fmt.Errorf("policy.rules[%d].guardrail is required for action: guardrail", i)
			}
			if !guardrailNames[r.Guardrail] {
				return fmt.Errorf("policy.rules[%d].guardrail references unknown guardrail %q", i, r.Guardrail)
			}
		} else if r.Guardrail != "" {
			return fmt.Errorf("policy.rules[%d].guardrail is only valid with action: guardrail", i)
		}
	}
	if err := validateToolSearch(&c.ToolSearch); err != nil {
		return err
	}
	return nil
}

// validateRateLimitStore checks the backend selection. Redis requires a URL;
// an unreachable Redis at runtime degrades per fail_open rather than failing
// validation, so URL reachability is not checked here.
func validateRateLimitStore(c RateLimitStoreConfig) error {
	switch c.Type {
	case "", "in_memory":
		return nil
	case "redis":
		if c.URL == "" {
			return fmt.Errorf("rate_limit_store.url is required when type is redis")
		}
		u, err := url.Parse(c.URL)
		if err != nil {
			return fmt.Errorf("rate_limit_store.url %q: %w", netsec.RedactURL(c.URL), netsec.SanitizeURLError(err))
		}
		if u.Scheme != "redis" && u.Scheme != "rediss" {
			return fmt.Errorf("rate_limit_store.url %q: scheme must be redis or rediss", netsec.RedactURL(c.URL))
		}
		if u.Host == "" {
			return fmt.Errorf("rate_limit_store.url %q: host is required", netsec.RedactURL(c.URL))
		}
		if c.OperationTimeout < 0 {
			return fmt.Errorf("rate_limit_store.operation_timeout must not be negative")
		}
		if c.TLS.CAFile != "" {
			if err := validateCAFile(c.TLS.CAFile, "rate_limit_store.tls.ca_file"); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("rate_limit_store.type invalid value %q (want in_memory or redis)", c.Type)
	}
}

// guardrailNameRe restricts endpoint names so they are safe to embed in rule
// references, log fields, and metric labels.
var guardrailNameRe = regexp.MustCompile(`^[a-z0-9_-]+$`)

// validateGuardrails checks each endpoint and applies the timeout default.
// URLs follow the jwks_url M3 posture (validateJWKSURL): https everywhere
// except loopback, because a MITM on the webhook path could forge "pass"
// verdicts and disable the guardrail entirely. The timeout is bounded because
// guardrail calls are synchronous on the request hot path.
func validateGuardrails(gs []GuardrailEndpoint) error {
	names := map[string]bool{}
	for i := range gs {
		g := &gs[i]
		if !guardrailNameRe.MatchString(g.Name) {
			return fmt.Errorf("guardrails[%d].name %q must match %s", i, g.Name, guardrailNameRe)
		}
		if names[g.Name] {
			return fmt.Errorf("duplicate guardrail name %q", g.Name)
		}
		names[g.Name] = true
		if err := validateJWKSURL(g.URL); err != nil {
			return fmt.Errorf("guardrails[%d].url: %w", i, err)
		}
		if g.Timeout == 0 {
			g.Timeout = DefaultGuardrailTimeout
		}
		if g.Timeout < 0 || g.Timeout > MaxGuardrailTimeout {
			return fmt.Errorf("guardrails[%d].timeout must be > 0 and <= %s, got %s", i, MaxGuardrailTimeout, g.Timeout)
		}
		if t := g.Breaker.FailureThreshold; t != nil && *t < 0 {
			return fmt.Errorf("guardrails[%d].breaker.failure_threshold must be >= 0 (0 disables the breaker), got %d", i, *t)
		}
		if g.Breaker.OpenDuration < 0 || g.Breaker.OpenDuration > MaxGuardrailBreakerOpen {
			return fmt.Errorf("guardrails[%d].breaker.open_duration must be >= 0 and <= %s, got %s", i, MaxGuardrailBreakerOpen, g.Breaker.OpenDuration)
		}
		if g.Breaker.OpenDuration == 0 {
			g.Breaker.OpenDuration = DefaultGuardrailBreakerOpen
		}
		if m := g.MaxBodyBytes; m != nil && *m < 0 {
			return fmt.Errorf("guardrails[%d].max_body_bytes must be >= 0 (0 removes the cap), got %d", i, *m)
		}
	}
	return nil
}

// validateShutdown rejects negative durations and applies the default grace.
// DrainSignalWindow defaults to 0 (no added shutdown latency); operators opt in.
func validateShutdown(c *ShutdownConfig) error {
	if c.Grace < 0 {
		return fmt.Errorf("shutdown.grace must not be negative")
	}
	if c.DrainSignalWindow < 0 {
		return fmt.Errorf("shutdown.drain_signal_window must not be negative")
	}
	if c.Grace == 0 {
		c.Grace = DefaultShutdownGrace
	}
	return nil
}

func validateToolSearch(c *ToolSearchConfig) error {
	if !c.Enabled {
		return nil
	}
	if c.Mode == "" {
		c.Mode = "passthrough"
	}
	switch c.Mode {
	case "passthrough", "synthesize":
	default:
		return fmt.Errorf("tool_search.mode must be passthrough or synthesize, got %q", c.Mode)
	}
	if c.RefreshInterval < 0 {
		return fmt.Errorf("tool_search.refresh_interval must be >= 0, got %s", c.RefreshInterval)
	}
	if c.RefreshInterval == 0 {
		c.RefreshInterval = 60 * time.Second
	}
	if c.MaxResults < 0 {
		return fmt.Errorf("tool_search.max_results must be >= 0, got %d", c.MaxResults)
	}
	if c.MaxResults == 0 {
		c.MaxResults = 20
	}
	return nil
}

func validateTLS(c TLSConfig) error {
	if !c.Enabled() {
		return nil
	}
	if c.CertFile == "" && c.KeyFile != "" {
		return fmt.Errorf("tls.cert_file is required when tls.key_file is set")
	}
	if c.KeyFile == "" && c.CertFile != "" {
		return fmt.Errorf("tls.key_file is required when tls.cert_file is set")
	}
	if c.ClientCA != "" && (c.CertFile == "" || c.KeyFile == "") {
		return fmt.Errorf("tls.client_ca requires tls.cert_file and tls.key_file")
	}
	return nil
}

func validateTelemetry(c TelemetryConfig) error {
	for _, item := range []struct {
		name string
		ec   ExporterConfig
	}{
		{"customer", c.Customer},
		{"operator", c.Operator},
	} {
		if !item.ec.Enabled {
			continue
		}
		if item.ec.Endpoint == "" {
			return fmt.Errorf("telemetry.%s.endpoint is required when enabled", item.name)
		}
		if err := validateHTTPURL(item.ec.Endpoint); err != nil {
			return fmt.Errorf("telemetry.%s.endpoint: %w", item.name, err)
		}
	}
	return nil
}

func validateInputRateLimit(c InputRateLimitConfig) error {
	if !c.Enabled {
		return nil
	}
	if c.RequestsPerSecond <= 0 {
		return fmt.Errorf("input_rate_limit.requests_per_second must be > 0 when enabled")
	}
	if c.Burst <= 0 {
		return fmt.Errorf("input_rate_limit.burst must be > 0 when enabled")
	}
	return nil
}

func validateAudit(c *AuditConfig) error {
	if c.Path == "" {
		return fmt.Errorf("audit.path is required")
	}
	if c.MaxSizeMB < 0 {
		return fmt.Errorf("audit.max_size_mb must be >= 0")
	}
	if c.MaxSizeMB == 0 {
		c.MaxSizeMB = 100
	}
	if !c.CompressRotatedSet {
		c.CompressRotated = true
	}
	for i := range c.Sinks {
		s := &c.Sinks[i]
		if err := validateAuditSinkCommon(s); err != nil {
			return fmt.Errorf("audit.sinks[%d]: %w", i, err)
		}
		switch s.Type {
		case "webhook":
			if err := validateWebhookSink(s); err != nil {
				return fmt.Errorf("audit.sinks[%d]: %w", i, err)
			}
		case "gcs":
			if s.Bucket == "" {
				return fmt.Errorf("audit.sinks[%d].bucket is required", i)
			}
		case "s3":
			if s.Bucket == "" {
				return fmt.Errorf("audit.sinks[%d].bucket is required", i)
			}
			if s.Region == "" {
				return fmt.Errorf("audit.sinks[%d].region is required", i)
			}
			if s.ObjectLock && s.RetentionDays == 0 {
				s.RetentionDays = 2555
			}
		case "kafka":
			if err := validateKafkaSink(s); err != nil {
				return fmt.Errorf("audit.sinks[%d]: %w", i, err)
			}
		default:
			return fmt.Errorf("audit.sinks[%d].type invalid value %q", i, s.Type)
		}
	}
	return nil
}

// maxAuditRetentionDays caps audit sink retention_days at ~100 years so
// converting days to time.Duration in objectSink cannot overflow int64.
const maxAuditRetentionDays = 36500

func validateAuditSinkCommon(s *AuditSink) error {
	if s.FlushInterval < 0 {
		return fmt.Errorf("flush_interval must be >= 0")
	}
	if s.FlushBatchLines < 0 {
		return fmt.Errorf("flush_batch_lines must be >= 0")
	}
	if s.FlushBatchBytes < 0 {
		return fmt.Errorf("flush_batch_bytes must be >= 0")
	}
	if s.RetentionDays < 0 || s.RetentionDays > maxAuditRetentionDays {
		return fmt.Errorf("retention_days must be between 0 and %d", maxAuditRetentionDays)
	}
	if s.Retry.MaxAttempts < 0 {
		return fmt.Errorf("retry.max_attempts must be >= 0")
	}
	if s.Retry.InitialInterval < 0 {
		return fmt.Errorf("retry.initial_interval must be >= 0")
	}
	if s.Retry.MaxInterval < 0 {
		return fmt.Errorf("retry.max_interval must be >= 0")
	}
	return nil
}

// validateTrustedProxies checks the Forwarded/X-Forwarded-For trust set.
//
// A /0 entry (0.0.0.0/0, ::/0) is rejected outright: with it every peer is
// trusted, so a directly connected client's own Forwarded/X-Forwarded-For
// value becomes its identity. That identity feeds the pre-auth input limiter,
// anonymous policy rate-limit buckets, and the audit principal for
// unauthenticated callers — one "just make it work behind the LB" token would
// turn the flood limiter into a per-request bypass (rotate a forged header,
// get a fresh bucket) and let an anonymous caller pick its own audit identity.
//
// Wider-than-/8 (v4) and wider-than-/32 (v6) prefixes are accepted with a
// warning: they are occasionally legitimate (a single cloud region), but they
// are broad enough to cover hosts the operator did not mean to trust.
func validateTrustedProxies(cidrs []string) error {
	for i, cidr := range cidrs {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			return fmt.Errorf("trusted_proxies[%d] must be a valid CIDR: %w", i, err)
		}
		ones, bits := network.Mask.Size()
		if ones == 0 {
			return fmt.Errorf("trusted_proxies[%d] %q covers every address, which makes the forwarded client identity attacker-chosen (bypassing the pre-auth rate limiter and choosing the audit principal); list only the proxy CIDRs", i, cidr)
		}
		// /8 for IPv4 and /32 for IPv6 are the "very broad" thresholds.
		if (bits == 128 && ones < 32) || (bits == 32 && ones < 8) {
			slog.Warn("trusted_proxies entry is very broad; every host it covers may choose its own forwarded identity", "cidr", cidr, "prefix_len", ones)
		}
	}
	return nil
}

// DefaultMetadataPath is the RFC 9728 protected-resource metadata path served
// when auth.oauth.metadata_path is omitted.
const DefaultMetadataPath = "/.well-known/oauth-protected-resource"

// metadataPathReservedRoutes are the paths the gateway's own mux registers
// ("POST /mcp", "GET /healthz", "GET /readyz"). A metadata path equal to one
// of them would either conflict or silently take over a built-in route, so it
// is rejected. Comparison is case-insensitive: the mux is case-sensitive, so
// "/MCP" would not literally collide, but a differently-cased twin is almost
// always a mistake and rejecting it keeps config validate and serve identical.
var metadataPathReservedRoutes = []string{"/mcp", "/healthz", "/readyz"}

// ValidateMetadataPath checks auth.oauth.metadata_path against the shape the
// startup mux can register as a literal pattern. Go's ServeMux panics on a
// malformed or conflicting pattern, so an operator typo (a missing leading
// slash, a percent-encoded segment, a query string, a "{wildcard}", a "../"
// segment, or a collision with /mcp) would crash the gateway at boot with a
// stack trace instead of a config error.
//
// This is the single validator used by both config.Load/Validate and the
// server's startup and SIGHUP paths, so `mcpgw config validate` and the
// running gateway accept and reject exactly the same values. The empty string
// is accepted because the server substitutes DefaultMetadataPath.
func ValidateMetadataPath(p string) error {
	if p == "" {
		return nil // default applied by the server via DefaultMetadataPath
	}
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("must be an absolute path beginning with \"/\"")
	}
	if strings.HasPrefix(p, "//") {
		return fmt.Errorf("must not begin with \"//\"")
	}
	if strings.ContainsAny(p, "?#") {
		return fmt.Errorf("must not contain a query (\"?\") or fragment (\"#\")")
	}
	// ServeMux unescapes path segments before matching and treats an escaped
	// slash as a segment boundary, so "%2f" and friends do not survive as the
	// literal the operator wrote. Require literal characters instead.
	if strings.Contains(p, "%") {
		return fmt.Errorf("must not contain percent-encoding; use literal path characters")
	}
	if strings.Contains(p, "\\") {
		return fmt.Errorf("must not contain a backslash")
	}
	// "{name}", "{name...}", and "{$}" are ServeMux wildcard syntax, not a
	// literal route.
	if strings.ContainsAny(p, "{}") {
		return fmt.Errorf("must be a literal path, not a ServeMux pattern with wildcards")
	}
	for _, r := range p {
		if r <= ' ' || r == 0x7f {
			return fmt.Errorf("must not contain whitespace or control characters")
		}
	}
	if path.Clean(p) != p {
		return fmt.Errorf("must be a clean path (no \".\"/\"..\" segments, duplicate, or trailing slashes): %q", p)
	}
	if p == "/" {
		return fmt.Errorf("\"/\" would shadow the whole mux; use the RFC 9728 default %s", DefaultMetadataPath)
	}
	lower := strings.ToLower(p)
	for _, reserved := range metadataPathReservedRoutes {
		if lower == reserved {
			return fmt.Errorf("%q is already registered by the gateway", p)
		}
	}
	return nil
}

func validateKafkaSink(s *AuditSink) error {
	if len(s.Brokers) == 0 {
		return fmt.Errorf("brokers must be non-empty")
	}
	for i, broker := range s.Brokers {
		host, port, err := net.SplitHostPort(broker)
		if err != nil || host == "" || port == "" {
			return fmt.Errorf("brokers[%d] must be host:port", i)
		}
	}
	if s.Topic == "" {
		return fmt.Errorf("topic is required")
	}
	if strings.ContainsAny(s.Topic, " \t\r\n") {
		return fmt.Errorf("topic must not contain whitespace")
	}
	switch s.PartitionStrategy {
	case "", "round_robin", "hash", "sticky":
	default:
		return fmt.Errorf("partition_strategy must be round_robin, hash, or sticky")
	}
	switch s.PartitionKey {
	case "", "session_id", "auth_key_id", "tool_name", "method", "event_id":
	case "request_id":
		slog.Warn("kafka partition_key \"request_id\" is deprecated; use \"event_id\" instead")
	default:
		return fmt.Errorf("partition_key must be session_id, auth_key_id, tool_name, method, or event_id")
	}
	switch s.Acks {
	case "", "0", "1", "all":
	default:
		return fmt.Errorf("acks must be 0, 1, or all")
	}
	switch s.Compression {
	case "", "none", "gzip", "snappy", "lz4", "zstd":
	default:
		return fmt.Errorf("compression must be none, gzip, snappy, lz4, or zstd")
	}
	if err := validateSinkTLS(s.SinkTLS); err != nil {
		return err
	}
	switch s.SASL.Mechanism {
	case "", "plain", "scram-sha-256", "scram-sha-512":
	default:
		return fmt.Errorf("sasl.mechanism must be plain, scram-sha-256, or scram-sha-512")
	}
	if s.SASL.Mechanism != "" {
		// Credentials are read from the environment at sink construction; a
		// missing env-var NAME means the broker receives empty credentials and
		// every flush fails, so it is a config error, not a warning.
		if s.SASL.UsernameEnv == "" || s.SASL.PasswordEnv == "" {
			return fmt.Errorf("sasl.username_env and sasl.password_env are both required when sasl.mechanism is set")
		}
		// SASL without TLS leaves the broker session unauthenticated by
		// transport: PLAIN ships the password in cleartext and is refused
		// outright; SCRAM does not reveal the password but still lets an
		// on-path attacker relay or tamper with the audit stream, so it warns.
		if !s.SinkTLS.Configured() {
			if s.SASL.Mechanism == "plain" {
				return fmt.Errorf("sasl.mechanism plain sends the password in cleartext; set tls.enabled: true (or use scram-sha-256/512)")
			}
			slog.Warn("kafka sasl is enabled without tls: the broker handshake is unauthenticated and audit records travel in cleartext",
				"mechanism", s.SASL.Mechanism)
		}
		if s.SinkTLS.SkipVerify {
			slog.Warn("kafka sink TLS certificate verification is DISABLED (skip_verify); a MITM can impersonate the broker", "mechanism", s.SASL.Mechanism)
		}
		if s.SASL.UsernameEnv != "" && os.Getenv(s.SASL.UsernameEnv) == "" {
			slog.Warn("kafka sasl username env var is empty at config load", "env", s.SASL.UsernameEnv)
		}
		if s.SASL.PasswordEnv != "" && os.Getenv(s.SASL.PasswordEnv) == "" {
			slog.Warn("kafka sasl password env var is empty at config load", "env", s.SASL.PasswordEnv)
		}
	}
	return nil
}

func validateSinkTLS(c ClientTLSConfig) error {
	if c.CertFile == "" && c.KeyFile != "" {
		return fmt.Errorf("tls.cert_file is required when tls.key_file is set")
	}
	if c.KeyFile == "" && c.CertFile != "" {
		return fmt.Errorf("tls.key_file is required when tls.cert_file is set")
	}
	if c.CertFile != "" {
		if _, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile); err != nil {
			return fmt.Errorf("tls client key pair: %w", err)
		}
	}
	if c.CAFile != "" {
		return validateCAFile(c.CAFile, "tls.ca_file")
	}
	return nil
}

func validateCAFile(path, field string) error {
	body, err := os.ReadFile(path) // #nosec G304 -- CA bundle path is operator-configured.
	if err != nil {
		return fmt.Errorf("%s: %w", field, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(body) {
		return fmt.Errorf("%s must contain at least one PEM certificate", field)
	}
	return nil
}

func validateWebhookSink(s *AuditSink) error {
	u, err := url.Parse(s.URL)
	if err != nil {
		return fmt.Errorf("url: %w", err)
	}
	if u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("url must include scheme and host")
	}
	if u.Scheme == "http" && !s.AllowInsecure {
		return fmt.Errorf("webhook http requires allow_insecure: true")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("url scheme must be http or https")
	}
	if s.Method == "" {
		s.Method = "POST"
	}
	if s.Method != "POST" && s.Method != "PUT" {
		return fmt.Errorf("method must be POST or PUT")
	}
	switch s.Retry.Backoff {
	case "", "linear", "exponential":
	default:
		return fmt.Errorf("retry.backoff must be linear or exponential")
	}
	if err := validateSinkTLS(s.SinkTLS); err != nil {
		return err
	}
	return nil
}

// maxAuthKeys bounds len(AuthConfig.Keys). Each request runs one argon2id
// verification per key, so this caps worst-case per-request work.
const maxAuthKeys = 1024

func validateAuth(c AuthConfig) error {
	if c.OAuth.JWKSCacheTTL < 0 {
		return fmt.Errorf("auth.oauth.jwks_cache_ttl must be >= 0")
	}
	if c.OAuth.Leeway < 0 {
		return fmt.Errorf("auth.oauth.leeway must be >= 0")
	}
	if c.OAuth.CIMD.Timeout < 0 {
		return fmt.Errorf("auth.oauth.cimd.timeout must be >= 0")
	}
	if c.OAuth.CIMD.MaxBodyBytes < 0 {
		return fmt.Errorf("auth.oauth.cimd.max_body_bytes must be >= 0")
	}
	if c.OAuth.CIMD.CacheTTL < 0 {
		return fmt.Errorf("auth.oauth.cimd.cache_ttl must be >= 0")
	}
	if c.OAuth.Enabled && !c.Enabled {
		return fmt.Errorf("auth.enabled must be true when auth.oauth.enabled is true")
	}
	if !c.Enabled {
		return nil
	}
	if len(c.Keys) == 0 && !c.OAuth.Enabled {
		return fmt.Errorf("auth.keys must be non-empty when auth.enabled is true")
	}
	// Cap the key set: every request verifies a presented key against the whole
	// set with a 64 MiB argon2id derivation per key (see internal/auth), so
	// len(c.Keys) directly bounds worst-case per-request CPU+memory. 1024 keys is
	// far beyond any realistic deployment while still bounding a misconfiguration
	// or hostile config from turning each request into thousands of argon2 runs.
	if len(c.Keys) > maxAuthKeys {
		return fmt.Errorf("auth.keys must not exceed %d entries (got %d)", maxAuthKeys, len(c.Keys))
	}
	ids := map[string]bool{}
	now := time.Now()
	for i, k := range c.Keys {
		if k.ID == "" {
			return fmt.Errorf("auth.keys[%d].id is required", i)
		}
		if ids[k.ID] {
			return fmt.Errorf("duplicate auth key id %q", k.ID)
		}
		ids[k.ID] = true
		if _, err := auth.ParseHash(k.Hash); err != nil {
			return fmt.Errorf("auth.keys[%d].hash: %w", i, err)
		}
		if !k.ExpiresAt.IsZero() && now.After(k.ExpiresAt) {
			slog.Warn("auth key is expired at config load", "id", k.ID, "expires_at", k.ExpiresAt)
		}
	}
	if c.OAuth.Enabled {
		if err := validateOAuth(c.OAuth); err != nil {
			return err
		}
	}
	return nil
}

func validateOAuth(c OAuthConfig) error {
	// validateOAuth is only called when c.Enabled is true (see validateAuth),
	// so there is no need to re-check that here; the CIMD block below is
	// reachable only when both OAuth and CIMD are enabled.
	if c.Issuer == "" {
		return fmt.Errorf("auth.oauth.issuer required when oauth enabled")
	}
	if err := validateHTTPURL(c.Issuer); err != nil {
		return fmt.Errorf("auth.oauth.issuer: %w", err)
	}
	if c.Audience == "" {
		return fmt.Errorf("auth.oauth.audience required when oauth enabled")
	}
	if c.JWKSURL == "" {
		return fmt.Errorf("auth.oauth.jwks_url required when oauth enabled")
	}
	if err := validateJWKSURL(c.JWKSURL); err != nil {
		return fmt.Errorf("auth.oauth.jwks_url: %w", err)
	}
	if c.PublicURL != "" {
		if err := validateHTTPURL(c.PublicURL); err != nil {
			return fmt.Errorf("auth.oauth.public_url: %w", err)
		}
	}
	if err := ValidateMetadataPath(c.MetadataPath); err != nil {
		return fmt.Errorf("auth.oauth.metadata_path: %w", err)
	}
	return nil
}

func validateHTTPURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("scheme must be http or https")
	}
	if u.Host == "" {
		return fmt.Errorf("host is required")
	}
	return nil
}

// validateJWKSURL enforces HTTPS for the JWKS endpoint. The JWKS URL provides
// the public keys used to verify every bearer token, so a MITM on a plaintext
// http:// path can substitute an attacker-controlled key set and forge tokens
// accepted by the gateway — a full authentication bypass. HTTPS is required.
//
// The one exception is a loopback host (127.0.0.1, ::1, localhost), where
// there is no network path for a MITM and a local IdP/test server is expected.
func validateJWKSURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Host == "" {
		return fmt.Errorf("host is required")
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" && isLoopbackHost(u.Hostname()) {
		return nil
	}
	return fmt.Errorf("must use https (plaintext http is permitted only on loopback hosts; got scheme %q)", u.Scheme)
}

// isLoopbackHost reports whether host is a loopback address or the localhost
// name. It accepts the bracketed IPv6 form [::1] (Hostname() strips brackets).
func isLoopbackHost(host string) bool {
	host = strings.TrimSpace(host)
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	if ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// validateJSONPath checks the dot-notation path syntax used by field-scoped
// redaction: dot-separated keys, each optionally suffixed "[]" for array
// iteration (e.g. "result.content[].text"). Classic JSONPath ("$.a.b",
// bracket indexing) is NOT supported and is rejected here so a config written
// against the wrong syntax fails at load rather than silently never matching.
func validateJSONPath(path string) error {
	if path == "" {
		return fmt.Errorf("path must not be empty")
	}
	for _, seg := range strings.Split(path, ".") {
		key := strings.TrimSuffix(seg, "[]")
		if key == "" {
			return fmt.Errorf("empty segment in %q (dot-notation keys, optional [] suffix)", path)
		}
		if strings.ContainsAny(key, "$[]") {
			return fmt.Errorf("segment %q in %q: dot-notation only ($, [n] indexing unsupported; use key[] for array iteration)", seg, path)
		}
	}
	return nil
}

func validateMatch(m Match) error {
	if countToolMatchers(m) > 1 {
		return fmt.Errorf("at most one tool matcher may be set")
	}
	if m.ToolGlob != "" {
		if _, err := path.Match(m.ToolGlob, ""); err != nil {
			return fmt.Errorf("tool_glob: %w", err)
		}
	}
	if m.ToolRegex != "" {
		if _, err := CompileToolRegex(m.ToolRegex); err != nil {
			return fmt.Errorf("tool_regex: %w", err)
		}
	}
	if m.toolNameInSet && len(m.ToolNameIn) == 0 {
		return fmt.Errorf("tool_name_in must be non-empty")
	}
	switch m.Direction {
	case "", "client_to_server", "server_to_client":
	default:
		return fmt.Errorf("match.direction must be empty, client_to_server, or server_to_client; got %q", m.Direction)
	}
	if m.ResultType != "" {
		if m.ResultType != "input_required" {
			return fmt.Errorf("match.result_type must be \"input_required\"; got %q", m.ResultType)
		}
		if m.Direction != "server_to_client" {
			return fmt.Errorf("match.result_type requires direction: server_to_client (resultType only exists on responses)")
		}
	}
	return nil
}

func validateRouteMatch(m Match) error {
	if err := validateMatch(m); err != nil {
		return err
	}
	if countToolMatchers(m) == 0 {
		return fmt.Errorf("one tool matcher is required")
	}
	if m.Method != "" {
		return fmt.Errorf("method matcher is not supported for routes")
	}
	if m.Direction != "" {
		return fmt.Errorf("direction matcher is not supported for routes")
	}
	if !m.Claims.isEmpty() {
		return fmt.Errorf("claims matcher is not supported for routes")
	}
	return nil
}

func countToolMatchers(m Match) int {
	set := 0
	if m.ToolName != "" {
		set++
	}
	if m.ToolPrefix != "" {
		set++
	}
	if m.ToolGlob != "" {
		set++
	}
	if m.ToolRegex != "" {
		set++
	}
	if m.toolNameInSet {
		set++
	}
	return set
}
