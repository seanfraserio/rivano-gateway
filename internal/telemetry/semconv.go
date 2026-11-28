package telemetry

// MCP semantic-convention attribute keys. These mirror the namespace
// documented in docs/semconv.md and are the public stability contract
// for downstream trace consumers (Datadog APM, Grafana, etc).
const (
	AttrMethod           = "mcp.method"
	AttrToolName         = "mcp.tool.name"
	AttrSessionID        = "mcp.session.id"
	AttrPrincipal        = "mcp.principal"
	AttrTransport        = "mcp.transport"
	AttrUpstream         = "mcp.upstream"
	AttrErrorCode        = "mcp.error.code"
	AttrErrorKind        = "mcp.error.kind"
	AttrPolicyDecision   = "mcp.policy.decision"
	AttrPolicyRuleID     = "mcp.policy.rule_id"
	AttrAuthKeyID        = "mcp.auth.key_id"
	AttrAuthResult       = "mcp.auth.result"
	AttrOAuthClientID    = "mcp.auth.oauth_client_id"
	AttrOAuthClientName  = "mcp.auth.oauth_client_name"
	AttrAuthScopes       = "mcp.auth.scopes"
	AttrBytesIn          = "mcp.payload.bytes_in"
	AttrBytesOut         = "mcp.payload.bytes_out"
	AttrSynthesized      = "mcp.synthesized"
	AttrToolSearchHits   = "mcp.toolsearch.hits"
	AttrFramesTotal      = "mcp.frames.total"
	AttrFramesDenied     = "mcp.frames.denied"
	AttrFramesRedacted   = "mcp.frames.redacted"
	AttrDirection        = "mcp.direction"
	AttrProtocolVersion  = "mcp.protocol.version"     // MCP revision the client declared (_meta or header)
	AttrTaskHandle       = "mcp.task.handle"          // Tasks-extension taskId for cross-RPC correlation
	AttrTaskPinConflict  = "mcp.task.pin_conflict"    // upstream tried to claim a handle pinned to another upstream
	AttrAppServed        = "mcp.app.served"           // count of UI blocks forwarded unmodified
	AttrAppStripped      = "mcp.app.stripped"         // count of UI blocks removed by strip_app
	AttrGuardrailName    = "mcp.guardrail.name"       // guardrail endpoint behind a matched guardrail rule
	AttrGuardrailVerdict = "mcp.guardrail.verdict"    // pass|mask|reject|error_failopen
	AttrGuardrailLatency = "mcp.guardrail.latency_ms" // wall time of the webhook Check call
)
