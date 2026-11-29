package proxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/guardrail"
	"github.com/seanfraserio/rivano-gateway/internal/mcp"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
	"github.com/seanfraserio/rivano-gateway/internal/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// Frame is one SSE event extracted from the upstream stream.
//
// Per SSE spec (https://html.spec.whatwg.org/multipage/server-sent-events.html):
//   - Each frame consists of "event:", "id:", "data:" lines terminated by a
//     blank line. Lines starting with ":" are comments and ignored.
//   - Multiple "data:" lines in one frame are joined with "\n".
//
// Raw preserves field contents and blank lines, with CR and CRLF normalized
// to LF. Canonical endings allow immediate dispatch at CR without waiting for
// an optional LF, and prevent dropped frames from joining adjacent CR/LF bytes.
//
// Envelope is non-nil for a valid JSON-RPC request. ParseError retains
// rejection information; only validated responses may bypass request parsing.
type Frame struct {
	Event      string
	ID         string
	Data       []byte
	Raw        []byte
	Envelope   *mcp.Envelope // nil if Data wasn't valid JSON-RPC
	ParseError error
}

// Scanner parses an SSE stream into Frames. One Scanner per response body.
type Scanner struct {
	r          *bufio.Reader
	maxData    int  // per-frame data byte cap
	maxRaw     int  // total framing byte cap, including comments and unknown fields
	frameBytes int  // wire bytes in the current Next call, before normalization
	skipLF     bool // a CR already ended the line; skip only its optional LF
	crBytes    int  // wire size at that CR, even across Next calls
}

const maxSSEFrameOverheadBytes = 64 << 10

// NewScanner returns a Scanner reading from r. maxData caps the bytes of
// "data:" content per frame; 0 → 1 MiB default. Total raw framing bytes are
// capped at maxData plus 64 KiB so comments, unknown fields, and unterminated
// lines cannot bypass the data limit and allocate unbounded memory.
func NewScanner(r io.Reader, maxData int) *Scanner {
	if maxData <= 0 {
		maxData = 1 << 20
	}
	return &Scanner{
		r:       bufio.NewReaderSize(r, 32<<10),
		maxData: maxData,
		maxRaw:  maxData + maxSSEFrameOverheadBytes,
	}
}

// Next reads the next SSE frame. Returns io.EOF when the stream ends
// cleanly. Other errors indicate malformed framing or oversize data.
//
// activityReader invokes onRead after every read that returns bytes. It lets
// the idle watchdog treat ANY upstream traffic as liveness — including SSE
// comment keepalives and blank lines, which Scanner.Next consumes without
// returning a frame.
type activityReader struct {
	r      io.Reader
	onRead func()
}

func (a *activityReader) Read(p []byte) (int, error) {
	n, err := a.r.Read(p)
	if n > 0 {
		a.onRead()
	}
	return n, err
}

// readLine recognizes CR, LF, and CRLF without reading past a terminator.
// Raw is normalized to LF, but limits count wire bytes, including skipped LFs.
func (s *Scanner) readLine(raw *bytes.Buffer) ([]byte, error) {
	line := make([]byte, 0, 256)
	for {
		b, err := s.r.ReadByte()
		if err != nil {
			return line, err
		}
		if s.skipLF {
			s.skipLF = false
			if b == '\n' {
				// A CR-ending frame can dispatch before this LF arrives. Check
				// its cap now, but do not charge it to the following frame.
				if s.crBytes >= s.maxRaw {
					return nil, fmt.Errorf("sse: frame bytes exceed %d bytes", s.maxRaw)
				}
				if s.frameBytes > 0 {
					s.frameBytes++
				}
				continue
			}
		}
		if s.frameBytes >= s.maxRaw {
			return nil, fmt.Errorf("sse: frame bytes exceed %d bytes", s.maxRaw)
		}
		s.frameBytes++
		if b == '\r' {
			s.skipLF = true
			s.crBytes = s.frameBytes
			b = '\n'
		}
		raw.WriteByte(b)
		line = append(line, b)
		if b == '\n' {
			return line, nil
		}
	}
}

// On a non-nil error, the returned Frame may still be partially populated
// if the stream ended mid-frame; callers should normally ignore it.
func (s *Scanner) Next() (*Frame, error) {
	s.frameBytes = 0
	var f Frame
	var data bytes.Buffer
	var raw bytes.Buffer
	sawAny := false

	for {
		line, err := s.readLine(&raw)
		if err != nil && err != io.EOF {
			return nil, err
		}
		if len(line) > 0 {
			sawAny = true
		}

		// Strip the CR, LF, or CRLF line terminator for processing.
		proc := line
		if len(proc) > 0 && proc[len(proc)-1] == '\n' {
			proc = proc[:len(proc)-1]
		}
		if len(proc) > 0 && proc[len(proc)-1] == '\r' {
			proc = proc[:len(proc)-1]
		}

		if len(proc) == 0 && err == nil {
			// Control blocks (comments, retry, id-only) carry no protocol data.
			if data.Len() == 0 {
				f.Raw = raw.Bytes()
				return &f, nil
			}
			f.Data = data.Bytes()
			f.Raw = raw.Bytes()
			f.Envelope, f.ParseError = mcp.Parse(f.Data)
			return &f, nil
		}

		switch {
		case bytes.HasPrefix(proc, []byte("event:")):
			f.Event = string(bytes.TrimSpace(proc[len("event:"):]))
		case bytes.HasPrefix(proc, []byte("id:")):
			f.ID = string(bytes.TrimSpace(proc[len("id:"):]))
		case bytes.HasPrefix(proc, []byte("data:")):
			if data.Len() > 0 {
				data.WriteByte('\n')
			}
			data.Write(bytes.TrimSpace(proc[len("data:"):]))
			if data.Len() > s.maxData {
				return nil, fmt.Errorf("sse: frame data exceeds %d bytes", s.maxData)
			}
		case bytes.HasPrefix(proc, []byte(":")):
			// Comment line — ignored.
		default:
			// Unknown field name; SSE spec says ignore. Some servers
			// emit malformed lines; we tolerate and continue.
		}

		if err != nil {
			// Stream ended. If we have buffered data, emit a final frame.
			if data.Len() > 0 {
				f.Data = data.Bytes()
				f.Raw = raw.Bytes()
				f.Envelope, f.ParseError = mcp.Parse(f.Data)
				return &f, nil
			}
			// Otherwise propagate (io.EOF or other).
			if err == io.EOF && !sawAny {
				return nil, io.EOF
			}
			return nil, err
		}
	}
}

// streamSSEWithPolicy is the policy-aware replacement for the old byte-passthrough
// streamSSE. Each SSE frame whose data is a valid JSON-RPC envelope is run through
// the policy engine in the server_to_client direction. Deny drops the frame;
// redact rewrites its data: line(s) using dec.MutatedBody.
//
// Data must be a valid protocol request or response; invalid data is dropped
// and audited. SSE controls without data are forwarded unmodified.
//
// Per-frame audit lines carry direction="server_to_client" and the same
// principal/session/auth fields as the parent request, threaded via auditFrame.
//
// stripApp: when true, each frame's data is run through stripUIBlocks before
// forwarding. The decision is derived from the inbound tools/call evaluation
// (client_to_server direction) and passed in so we don't re-evaluate it per frame.
// Non-tool-call frames (tools/list, resources/*, ping, etc.) are safe to inspect —
// stripUIBlocks is a no-op on bodies without result.content[].
//
// Telemetry: frame counters are set on span as mcp.frames.total / denied / redacted.
// mcp.app.stripped is set when non-zero.
// sseTruncatedEvent is the terminal SSE frame written to the client when the
// upstream stream is cut mid-flight. The status line is already 200 by the time
// we read frames, so this event is the only in-band signal the client gets that
// the response is incomplete (COR-1).
var sseTruncatedEvent = []byte("event: error\ndata: {\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32002,\"message\":\"sse_truncated\"}}\n\n")

// maxSSEFramesPerStream bounds CPU spent parsing a pathological stream of tiny
// frames on ordinary request streams. Per-frame data bytes are separately
// capped by maxFrameBytes. Long-lived subscriptions/listen streams override
// this via sseStreamOpts.maxFrames.
const maxSSEFramesPerStream = 10000

// sseStreamOpts carries the per-stream policy/telemetry context for
// streamSSEWithPolicy.
type sseStreamOpts struct {
	eng        *policy.Engine
	guardrails *guardrail.Registry
	principal  string
	identity   *policy.Identity
	// auditFrame writes one audit line per governed frame. subscriptionID is
	// the frame's _meta subscriptionId tag ("" off listen streams).
	auditFrame  func(action, ruleID, errKind, method, subscriptionID string, stripped int)
	span        trace.Span
	stripApp    bool
	stripRuleID string
	// maxFrameBytes caps per-frame data bytes (0 → 1 MiB default); operator-
	// configurable so large legitimate frames are not silently dropped (COR-2).
	maxFrameBytes int
	// inboundMethod/inboundParams label synthesized response envelopes
	// (frames with no method of their own) so server_to_client rules and
	// params-dependent behavior (subscription-id tagging) govern them.
	inboundMethod string
	inboundParams json.RawMessage
	// inboundID is the client request's JSON-RPC id. When non-empty, a response
	// frame whose id is absent or different is invalid upstream protocol and
	// is dropped; empty (notifications, direct test calls) disables the check.
	// Server-initiated requests and notifications are never response frames,
	// so they are unaffected.
	inboundID json.RawMessage
	// learnTask sees validated responses before policy, never rejected data.
	learnTask func(response *mcp.Response)
	// wrapHeaders rewrites the sanitized upstream headers (session binding)
	// before they are copied to the client. nil fails closed: the upstream's
	// Mcp-Session-Id is dropped rather than exposed raw.
	wrapHeaders func(http.Header)
	// maxFrames overrides maxSSEFramesPerStream when > 0. Set high for
	// long-lived subscriptions/listen streams.
	maxFrames int
	// idleTimeout, when > 0, cuts the stream if no frame arrives for this
	// long. Used on subscriptions/listen streams, which have no overall
	// client timeout: without it an upstream that goes silent (but keeps the
	// connection open) pins a goroutine and an SSE response forever.
	idleTimeout time.Duration
	// writeStallTimeout bounds each downstream write+flush (0 →
	// sseWriteStallTimeout). A client that stops reading would otherwise block
	// the write, pinning this goroutine and the upstream stream.
	writeStallTimeout time.Duration
}

// armWriteDeadline sets the per-write deadline on the client connection.
// http.ErrNotSupported (httptest recorders, wrappers without deadline support)
// is expected and ignored; any other failure means the connection is already
// broken and the write that follows reports it.
func armWriteDeadline(rc *http.ResponseController, d time.Duration) {
	if d <= 0 {
		d = sseWriteStallTimeout
	}
	_ = rc.SetWriteDeadline(time.Now().Add(d))
}

// flushWithDeadline flushes under the already-armed write deadline. A writer
// that cannot flush (http.ErrNotSupported) is not an error.
func flushWithDeadline(rc *http.ResponseController) error {
	if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	return nil
}

// streamSSEWithPolicy returns the audit error_kind for the stream outcome: ""
// on a clean end, "sse_truncated" if the stream was cut mid-flight.
func streamSSEWithPolicy(w http.ResponseWriter, resp *http.Response, o sseStreamOpts) (errKind string) {
	eng, principal, identity := o.eng, o.principal, o.identity
	auditFrame, span, stripApp := o.auditFrame, o.span, o.stripApp
	maxFrameBytes, inboundMethod, learnTask := o.maxFrameBytes, o.inboundMethod, o.learnTask
	frameLimit := o.maxFrames
	if frameLimit <= 0 {
		frameLimit = maxSSEFramesPerStream
	}
	// Forward only the upstream's protocol metadata (notably Mcp-Session-Id),
	// as the buffered JSON path does. Cookies, redirect targets, caching
	// directives and an upstream Content-Type never cross the origin boundary;
	// the stream framing headers are set below.
	fwd := forwardedResponseHeaders(resp.Header)
	if o.wrapHeaders != nil {
		o.wrapHeaders(fwd)
	} else {
		fwd.Del(sessionHeader)
	}
	for k, vs := range fwd {
		if http.CanonicalHeaderKey(k) == "Content-Length" {
			continue
		}
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	// Normalize to bare "text/event-stream": SSE clients don't need the upstream's
	// charset or other parameters, and existing tests assert this exact value.
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(resp.StatusCode)
	rc := http.NewResponseController(w)
	// The deadline outlives the handler on a keep-alive connection (the server
	// only resets it when WriteTimeout > 0), so clear it on every exit.
	defer func() { _ = rc.SetWriteDeadline(time.Time{}) }()

	var total, controlTotal, denied, redacted, stripped int

	// Idle watchdog: Scanner.Next blocks on Read with no deadline of its own,
	// so enforcement works by closing the body from the side — the blocked
	// Read returns an error and the normal truncation path below reports it.
	// The timer is reset on every successful body read (not per frame): SSE
	// comment keepalives (": ping") and blank lines are consumed inside
	// Scanner.Next without returning, and a healthy upstream heartbeating
	// through a quiet period must not be cut as idle. Stop-before-Reset is
	// the documented safe pattern for a timer whose function may be in flight.
	var idle *time.Timer
	body := io.Reader(resp.Body)
	if o.idleTimeout > 0 {
		idle = time.AfterFunc(o.idleTimeout, func() {
			slog.Error("sse stream idle timeout", "timeout", o.idleTimeout, "principal", principal)
			_ = resp.Body.Close() // unblocks the pending Read; its error is the signal
		})
		defer idle.Stop()
		body = &activityReader{r: resp.Body, onRead: func() {
			idle.Stop()
			idle.Reset(o.idleTimeout)
		}}
	}

	s := NewScanner(body, maxFrameBytes)
streamLoop:
	for {
		f, err := s.Next()
		if f != nil {
			// Re-armed per frame, right before its writes: the deadline bounds
			// how long the client may sit on a write, not how long the stream
			// lives, so quiet gaps between frames never trip it.
			armWriteDeadline(rc, o.writeStallTimeout)
			if len(f.Data) == 0 {
				controlTotal++
				if controlTotal > frameLimit {
					slog.Error("sse stream control frame limit exceeded", "frames", controlTotal, "limit", frameLimit, "principal", principal)
					errKind = "sse_truncated"
					if _, werr := w.Write(sseTruncatedEvent); werr == nil {
						_ = flushWithDeadline(rc)
					}
					break streamLoop
				}
				if _, werr := w.Write(f.Raw); werr != nil {
					errKind = "client_write_error"
					break streamLoop
				}
				if flushWithDeadline(rc) != nil {
					errKind = "client_write_error"
					break streamLoop
				}
				continue
			}
			total++
			if total > frameLimit {
				slog.Error("sse stream frame limit exceeded", "frames", total, "limit", frameLimit, "principal", principal)
				errKind = "sse_truncated"
				if _, werr := w.Write(sseTruncatedEvent); werr == nil {
					_ = flushWithDeadline(rc)
				}
				break
			}
			// Response frames (result/error, no method) fail Parse, so the
			// scanner leaves Envelope nil. Synthesize one carrying the
			// inbound method — mirroring the non-SSE JSON response path — so
			// server_to_client rules (incl. result_type) govern result
			// frames instead of silently skipping them.
			if f.Envelope == nil {
				if response, perr := mcp.ParseResponse(f.Data); perr == nil {
					f.Envelope = response.Envelope(inboundMethod, o.inboundParams, f.Data)
				}
			}
			// An uncorrelated response is dropped before anything learns from it
			// or policy sees it, and is not treated as the request's response.
			if f.Envelope != nil && f.Envelope.Response != nil && len(o.inboundID) > 0 &&
				!responseCorrelates(o.inboundID, f.Data) {
				denied++
				auditFrame("deny_frame", "", "invalid_upstream_protocol", "", "", 0)
				continue
			}
			if f.Envelope == nil && f.ParseError != nil {
				denied++
				auditFrame("deny_frame", "", "invalid_upstream_protocol", "", "", 0)
				continue
			}
			// Task-handle learning sees every frame, before policy: even if a
			// rule later drops the frame, the upstream did mint the handle and
			// follow-up tasks/* calls must still find their owner.
			if learnTask != nil && f.Envelope.Response != nil {
				learnTask(f.Envelope.Response)
			}
			if f.Envelope != nil {
				subID := mcp.MetaSubscriptionID(f.Envelope.Params)
				frameStripped := 0
				// Match buffered JSON responses: strip first, then evaluate
				// response policy against the body that will actually be sent.
				if stripApp {
					if body, count := stripUIBlocks(f.Data); count > 0 {
						f.Data = body
						f.Raw = rewriteFrameData(f.Raw, body)
						f.Envelope.RawBody = body
						frameStripped += count
					}
				}
				dec := eng.Evaluate(principal, f.Envelope, "server_to_client", identity)
				stripRuleID := o.stripRuleID
				if dec.Action == "strip_app" {
					stripRuleID = dec.RuleID
					if body, count := stripUIBlocks(f.Data); count > 0 {
						f.Data = body
						f.Raw = rewriteFrameData(f.Raw, body)
						frameStripped += count
					}
				}
				frameDenied := dec.Action == "deny" ||
					dec.Action == "rate_limit_blocked" ||
					(dec.Action == "guardrail" && !(o.guardrails != nil && o.guardrails.FailOpen(dec.Guardrail)))
				if !frameDenied && (stripApp || dec.Action == "strip_app") {
					stripped += frameStripped
					auditFrame("strip_app", stripRuleID, "", f.Envelope.Method, subID, frameStripped)
				}
				switch dec.Action {
				case "deny":
					denied++
					auditFrame("deny_frame", dec.RuleID, "", f.Envelope.Method, subID, 0)
					// Drop the frame. A dropped RESPONSE would leave the client
					// waiting on its request id, so replace it with an error;
					// server-initiated requests/notifications stay dropped.
					if f.Envelope.Response != nil {
						if _, werr := w.Write(rewriteFrameData(f.Raw, sseErrorBody(f.Data, -32001, "policy_denied"))); werr != nil {
							errKind = "client_write_error"
							break streamLoop
						}
					}
				case "rate_limit_blocked":
					denied++
					auditFrame("rate_limit_blocked", dec.RuleID, "", f.Envelope.Method, subID, 0)
					// Drop the frame — rate-limited; same response-frame handling as deny.
					if f.Envelope.Response != nil {
						if _, werr := w.Write(rewriteFrameData(f.Raw, sseErrorBody(f.Data, -32003, "rate_limited"))); werr != nil {
							errKind = "client_write_error"
							break streamLoop
						}
					}
				case "redact":
					redacted++
					rewritten := rewriteFrameData(f.Raw, dec.MutatedBody)
					if _, werr := w.Write(rewritten); werr != nil {
						errKind = "client_write_error"
						break streamLoop
					}
					auditFrame("redact_frame", dec.RuleID, "", f.Envelope.Method, subID, 0)
				case "guardrail":
					// Guardrail webhooks apply to buffered JSON responses only (v1);
					// never silently fall through to default on SSE frames. Honor the
					// endpoint's fail posture (default fail-closed).
					if o.guardrails != nil && o.guardrails.FailOpen(dec.Guardrail) {
						slog.Warn("guardrail rule matched SSE frame; failing open per endpoint policy (SSE guardrails unsupported)",
							"guardrail", dec.Guardrail, "rule_id", dec.RuleID, "method", f.Envelope.Method)
						auditFrame("allow", dec.RuleID, "guardrail_unsupported_sse", f.Envelope.Method, subID, 0)
						if _, werr := w.Write(f.Raw); werr != nil {
							errKind = "client_write_error"
							break streamLoop
						}
					} else {
						slog.Warn("guardrail rule matched SSE frame; denying per fail-closed policy (SSE guardrails unsupported)",
							"guardrail", dec.Guardrail, "rule_id", dec.RuleID, "method", f.Envelope.Method)
						denied++
						auditFrame("deny_frame", dec.RuleID, "guardrail_unsupported_sse", f.Envelope.Method, subID, 0)
						if f.Envelope.Response != nil {
							if _, werr := w.Write(rewriteFrameData(f.Raw, sseErrorBody(f.Data, -32001, "policy_denied"))); werr != nil {
								errKind = "client_write_error"
								break streamLoop
							}
						}
					}
				default:
					if _, werr := w.Write(f.Raw); werr != nil {
						errKind = "client_write_error"
						break streamLoop
					}
				}
			}
			if flushWithDeadline(rc) != nil {
				errKind = "client_write_error"
				break streamLoop
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			// Mid-stream failure (oversize frame, upstream read error). The
			// client already received a 200 with earlier frames, so the status
			// cannot be changed; emit a terminal error event so the client sees
			// the cut, log it, and report error_kind so the final audit line and
			// span record the truncation instead of looking like a clean end.
			slog.Error("sse stream truncated mid-flight", "err", err, "principal", principal)
			errKind = "sse_truncated"
			armWriteDeadline(rc, o.writeStallTimeout)
			if _, werr := w.Write(sseTruncatedEvent); werr == nil {
				_ = flushWithDeadline(rc)
			}
			break
		}
	}

	span.SetAttributes(
		attribute.Int(telemetry.AttrFramesTotal, total),
		attribute.Int(telemetry.AttrFramesDenied, denied),
		attribute.Int(telemetry.AttrFramesRedacted, redacted),
	)
	if errKind != "" {
		span.SetAttributes(attribute.String(telemetry.AttrErrorKind, errKind))
	}
	if stripped > 0 {
		span.SetAttributes(attribute.Int(telemetry.AttrAppStripped, stripped))
	}
	return errKind
}

// rewriteFrameData replaces the data: line(s) of an SSE frame with newData.
// All other lines (event:, id:, comments) and the trailing blank line are preserved,
// with line endings normalized to LF. Replacement CR, LF, and CRLF are split into
// data: lines so a bare CR cannot introduce an unprefixed SSE field.
func rewriteFrameData(raw, newData []byte) []byte {
	raw = bytes.ReplaceAll(bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n")), []byte("\r"), []byte("\n"))
	newData = bytes.ReplaceAll(bytes.ReplaceAll(newData, []byte("\r\n"), []byte("\n")), []byte("\r"), []byte("\n"))
	var out bytes.Buffer
	var dataReplaced bool
	// raw is already in memory, so split it directly instead of using
	// bufio.Scanner, whose fixed max line length would silently drop the rest of
	// a frame whose data line exceeds it (max_sse_frame_bytes is operator-
	// configurable). A trailing LF terminates the last line rather than
	// starting another one.
	var lines [][]byte
	if len(raw) > 0 {
		lines = bytes.Split(bytes.TrimSuffix(raw, []byte{'\n'}), []byte{'\n'})
	}
	for _, line := range lines {
		if bytes.HasPrefix(line, []byte("data:")) {
			if !dataReplaced {
				// Emit replacement lines, splitting on \n.
				for _, part := range bytes.Split(newData, []byte{'\n'}) {
					out.WriteString("data: ")
					out.Write(part)
					out.WriteByte('\n')
				}
				dataReplaced = true
			}
			// Skip subsequent original data: lines.
			continue
		}
		out.Write(line)
		out.WriteByte('\n')
	}
	// Ensure terminating blank line (SSE frame separator).
	b := out.Bytes()
	if !bytes.HasSuffix(b, []byte("\n\n")) {
		out.WriteByte('\n')
	}
	return out.Bytes()
}

// sseErrorBody builds the JSON-RPC error that replaces a denied or
// rate-limited response frame, carrying the original frame's id so the client
// can complete the pending request. A missing or unparseable id becomes null.
func sseErrorBody(frameData []byte, code int, message string) []byte {
	id := json.RawMessage("null")
	var probe struct {
		ID json.RawMessage `json:"id"`
	}
	if json.Unmarshal(frameData, &probe) == nil && len(probe.ID) > 0 {
		id = probe.ID
	}
	type rpcError struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	body, _ := json.Marshal(struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   rpcError        `json:"error"`
	}{"2.0", id, rpcError{code, message}})
	return body
}
