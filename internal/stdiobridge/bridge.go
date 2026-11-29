package stdiobridge

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/seanfraserio/rivano-gateway/internal/netsec"
)

var httpClient = &http.Client{Timeout: 60 * time.Second, CheckRedirect: netsec.RejectRedirect}

const maxResponseBytes = 16 * 1024 * 1024 // mirror proxy.maxRequestBodyBytes; bound upstream response memory

const (
	headerSessionID       = "Mcp-Session-Id"
	headerProtocolVersion = "MCP-Protocol-Version"
	acceptHeader          = "application/json, text/event-stream"
	codeInternalError     = -32603
	codeParseError        = -32700
)

// maxErrorDetailBytes bounds how much of a Go error is echoed back to the
// stdio client in a synthesized JSON-RPC error. Transport errors can embed
// long URLs; the client needs the cause, not a transcript.
const maxErrorDetailBytes = 300

// outputError marks a failure writing to the client's stdout. It is the one
// exchange failure that must end Run: once the output stream is broken there
// is no way to report anything else, and continuing would consume stdin
// without answering it.
type outputError struct{ err error }

func (e *outputError) Error() string { return "stdout: " + e.err.Error() }
func (e *outputError) Unwrap() error { return e.err }

// bridge holds the Streamable HTTP client state shared across stdin lines.
type bridge struct {
	stdout          io.Writer
	endpoint        string
	sessionID       string
	protocolVersion string
}

// requestInfo is what the bridge needs to know about one stdin line.
type requestInfo struct {
	id           json.RawMessage // nil when the line has no usable JSON-RPC id
	method       string
	isInitialize bool
}

// parseRequest describes one stdin line. ok is false when the line is not
// valid JSON at all — that is a client framing/parse error, answered locally
// rather than forwarded.
func parseRequest(line []byte) (info requestInfo, ok bool) {
	var probe struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	if err := json.Unmarshal(line, &probe); err != nil {
		return requestInfo{}, false
	}
	info = requestInfo{method: probe.Method, isInitialize: probe.Method == "initialize"}
	// An id on a line without a method is a client response to a server
	// request; an HTTP failure must not be answered with a fabricated reply.
	trimmedID := bytes.TrimSpace(probe.ID)
	if probe.Method != "" && len(trimmedID) > 0 && string(trimmedID) != "null" {
		info.id = trimmedID
	}
	return info, true
}

// Run proxies newline-delimited JSON-RPC from stdin to the upstream MCP
// endpoint over Streamable HTTP, writing replies as JSONL to stdout.
//
// Failure policy — one exchange failing must not kill the session:
//
//   - Recoverable (transport error, non-2xx, oversize body, malformed upstream
//     JSON, SSE framing of a single response): answered with a synthesized
//     JSON-RPC error when the line carried an id, then the next line is read.
//     A notification (no id) is dropped silently, as JSON-RPC requires.
//   - Fatal (broken stdout, context cancellation, unwritable stdin): returned
//     from Run. Continuing past a dead output stream would consume the client's
//     requests while producing no replies.
func Run(ctx context.Context, stdin io.Reader, stdout io.Writer, upstreamURL string) error {
	b := &bridge{stdout: stdout, endpoint: strings.TrimRight(upstreamURL, "/") + "/mcp"}
	sc := bufio.NewScanner(stdin)
	sc.Buffer(make([]byte, 0, 1024*1024), 16*1024*1024)
	for sc.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line := sc.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		info, ok := parseRequest(line)
		if !ok {
			// Malformed JSON on stdin is a client bug, not an upstream
			// failure: report -32700 with a null id (the request id, if any,
			// is unknowable) and keep the session alive.
			if err := b.writeParseError("parse error: invalid JSON"); err != nil {
				return err
			}
			continue
		}
		if err := b.roundTrip(ctx, info, line); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			var outErr *outputError
			if errors.As(err, &outErr) {
				return err
			}
			if werr := b.writeSynthesizedError(info.id, codeInternalError, "upstream exchange failed: "+err.Error()); werr != nil {
				return werr
			}
		}
	}
	return sc.Err()
}

func (b *bridge) roundTrip(ctx context.Context, info requestInfo, line []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.endpoint, bytes.NewReader(line))
	if err != nil {
		return netsec.SanitizeURLError(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", acceptHeader)
	// initialize starts a new session, so it never carries session state
	// (this also covers re-initialization after a session expired).
	sentSession := false
	if !info.isInitialize {
		if b.sessionID != "" {
			req.Header.Set(headerSessionID, b.sessionID)
			sentSession = true
		}
		if b.protocolVersion != "" {
			req.Header.Set(headerProtocolVersion, b.protocolVersion)
		}
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("upstream: %w", netsec.SanitizeURLError(err))
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound && sentSession {
		// Spec: 404 for a request carrying a session id means the session expired.
		b.sessionID = ""
		return b.writeHTTPError(info, resp, "session expired")
	}
	if sid := resp.Header.Get(headerSessionID); sid != "" {
		b.sessionID = sid
	}
	if resp.StatusCode >= 400 {
		return b.writeHTTPError(info, resp, "")
	}

	mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if mt == "text/event-stream" {
		return b.readSSE(resp.Body, info)
	}
	return b.readJSON(resp.Body, info)
}

// writeHTTPError answers the stdio client for a failed HTTP exchange. The
// upstream body is never forwarded; a JSON-RPC error is emitted only when the
// request had an id, so the client is not left waiting.
func (b *bridge) writeHTTPError(info requestInfo, resp *http.Response, detail string) error {
	msg := fmt.Sprintf("upstream HTTP %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	if detail != "" {
		msg += ": " + detail
	}
	return b.writeSynthesizedError(info.id, codeInternalError, msg)
}

// writeSynthesizedError emits a JSON-RPC error object for id (null when the
// request id is unknown). It writes nothing for a notification, matching the
// spec's rule that a server never answers a message without an id.
func (b *bridge) writeSynthesizedError(id json.RawMessage, code int, message string) error {
	if id == nil {
		return nil
	}
	return b.writeErrorObject(id, code, message)
}

// writeParseError answers a stdin line that is not valid JSON. The id is
// unknowable by definition, so the reply carries JSON null — the one case
// where a reply is written without a request id.
func (b *bridge) writeParseError(message string) error {
	return b.writeErrorObject(json.RawMessage("null"), codeParseError, message)
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

func (b *bridge) writeErrorObject(id json.RawMessage, code int, message string) error {
	message = truncateUTF8(message, maxErrorDetailBytes)
	out, err := json.Marshal(struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}{
		JSONRPC: "2.0",
		ID:      id,
		Error: struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		}{Code: code, Message: message},
	})
	if err != nil {
		return err
	}
	return b.writeLine(out)
}

func (b *bridge) readJSON(body io.Reader, info requestInfo) error {
	data, err := io.ReadAll(io.LimitReader(body, maxResponseBytes+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > maxResponseBytes {
		return fmt.Errorf("upstream response exceeds %d byte limit", maxResponseBytes)
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil
	}
	return b.emit(data, info)
}

// readSSE parses a text/event-stream body incrementally and writes each
// dispatched event's data as one JSONL line.
func (b *bridge) readSSE(body io.Reader, info requestInfo) error {
	br := bufio.NewReader(io.LimitReader(body, maxResponseBytes+1))
	var total int64
	var data []byte
	hasData := false

	dispatch := func() error {
		defer func() { data, hasData = data[:0], false }()
		if !hasData || len(bytes.TrimSpace(data)) == 0 {
			return nil
		}
		return b.emit(data, info)
	}

	var skipLF bool
	for {
		line, err := readSSELine(br, &skipLF, &total)
		if len(line) > 0 || err == nil {
			switch {
			case len(line) == 0:
				if derr := dispatch(); derr != nil {
					return derr
				}
			case line[0] == ':':
				// comment / keepalive
			default:
				field, value, _ := bytes.Cut(line, []byte(":"))
				if string(field) == "data" {
					value = bytes.TrimPrefix(value, []byte(" "))
					if hasData {
						data = append(data, '\n')
					}
					data = append(data, value...)
					hasData = true
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				// Tolerate a final event not terminated by a blank line.
				return dispatch()
			}
			return err
		}
	}
}

// readSSELine reads a single SSE line terminated by CR, LF, or CRLF per
// WHATWG SSE §9.2.6, without reading past a CR to check for a trailing LF.
func readSSELine(br *bufio.Reader, skipLF *bool, total *int64) ([]byte, error) {
	var line []byte
	for {
		n := br.Buffered()
		if n == 0 {
			if _, err := br.Peek(1); err != nil {
				return line, err
			}
			n = br.Buffered()
		}
		buf, _ := br.Peek(n)
		if *skipLF {
			*skipLF = false
			if buf[0] == '\n' {
				_, _ = br.Discard(1)
				*total++
				if *total > maxResponseBytes {
					return nil, fmt.Errorf("upstream response exceeds %d byte limit", maxResponseBytes)
				}
				continue
			}
		}
		if idx := bytes.IndexAny(buf, "\r\n"); idx >= 0 {
			term := buf[idx]
			consume := idx + 1
			if *total+int64(consume) > maxResponseBytes {
				return nil, fmt.Errorf("upstream response exceeds %d byte limit", maxResponseBytes)
			}
			line = append(line, buf[:idx]...)
			_, _ = br.Discard(consume)
			*total += int64(consume)
			if term == '\r' {
				*skipLF = true
			}
			return line, nil
		}
		if *total+int64(len(buf)) > maxResponseBytes {
			return nil, fmt.Errorf("upstream response exceeds %d byte limit", maxResponseBytes)
		}
		line = append(line, buf...)
		_, _ = br.Discard(len(buf))
		*total += int64(len(buf))
	}
}

// emit compacts one JSON message to a single line, tracks the negotiated
// protocol version from an initialize result, and writes it to stdout.
func (b *bridge) emit(msg []byte, info requestInfo) error {
	var compact bytes.Buffer
	if err := json.Compact(&compact, msg); err != nil {
		return fmt.Errorf("upstream returned invalid JSON: %w", err)
	}
	if info.isInitialize {
		var res struct {
			Result struct {
				ProtocolVersion string `json:"protocolVersion"`
			} `json:"result"`
		}
		if json.Unmarshal(compact.Bytes(), &res) == nil && res.Result.ProtocolVersion != "" {
			b.protocolVersion = res.Result.ProtocolVersion
		}
	}
	return b.writeLine(compact.Bytes())
}

func (b *bridge) writeLine(line []byte) error {
	out := make([]byte, 0, len(line)+1)
	out = append(out, line...)
	out = append(out, '\n')
	if _, err := b.stdout.Write(out); err != nil {
		return &outputError{err: err}
	}
	return nil
}
