package proxy

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"testing"
	"time"
)

type deliveryFailureWriter struct {
	*httptest.ResponseRecorder
	failWrite bool
}

func (w *deliveryFailureWriter) Write(p []byte) (int, error) {
	if w.failWrite {
		return 0, io.ErrClosedPipe
	}
	return w.ResponseRecorder.Write(p)
}

func (*deliveryFailureWriter) FlushError() error { return io.ErrClosedPipe }

func TestDownstreamDeliveryErrorIsAudited(t *testing.T) {
	for _, contentType := range []string{"application/json", "text/event-stream"} {
		for _, failWrite := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/write=%t", contentType, failWrite), func(t *testing.T) {
				h, _, path := idRig(t, func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", contentType)
					body := `{"jsonrpc":"2.0","id":1,"result":{}}`
					if contentType == "text/event-stream" {
						body = "data: " + body + "\n\n"
					}
					_, _ = io.WriteString(w, body)
				})
				w := &deliveryFailureWriter{ResponseRecorder: httptest.NewRecorder(), failWrite: failWrite}
				h.ServeHTTP(w, httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)))
				entries := readAuditLinesFromPath(t, path)
				if len(entries) != 1 || entries[0].Action != "allow" || entries[0].ErrorKind != "client_write_error" {
					t.Fatalf("unexpected delivery audit: %+v", entries)
				}
			})
		}
	}
}

// cmd/mcpgw leaves the server WriteTimeout at 0 so SSE streams can live
// indefinitely, so the proxy must bound each downstream write itself: a client
// that stops reading must not pin the handler goroutine and the upstream
// stream.

func TestSSEStalledReaderReleasesHandlerAndUpstream(t *testing.T) {
	// ~900 KB per frame (under the 1 MiB frame cap) fills socket buffers within
	// a few frames, so the gateway's write blocks quickly.
	bigFrame := "event: message\ndata: " +
		`{"jsonrpc":"2.0","method":"notifications/message","params":{"data":"` +
		strings.Repeat("x", 900_000) + `"}}` + "\n\n"

	upstreamCancelled := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		defer close(upstreamCancelled)
		for i := 0; i < 2000; i++ {
			if r.Context().Err() != nil {
				return
			}
			if _, err := io.WriteString(w, bigFrame); err != nil {
				return
			}
			fl.Flush()
		}
	}))
	t.Cleanup(upstream.Close)

	h, _, auditPath := idRig(t, func(http.ResponseWriter, *http.Request) {})
	h.upstreams["up"] = upstream.URL
	h.writeStallTimeout = 200 * time.Millisecond

	handlerDone := make(chan struct{})
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(handlerDone)
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(gw.Close)

	conn, err := net.Dial("tcp", gw.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	// Closing the client socket unblocks a handler stuck in Write, so a
	// regression fails the assertions below rather than hanging the suite.
	t.Cleanup(func() { _ = conn.Close() })
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetReadBuffer(4096)
	}
	const req = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{}}}`
	fmt.Fprintf(conn, "POST /mcp HTTP/1.1\r\nHost: gw\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(req), req)

	// Read the response headers, then stop reading altogether.
	br := bufio.NewReaderSize(conn, 512)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("reading response headers: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}

	select {
	case <-handlerDone:
	case <-time.After(5 * time.Second):
		t.Fatal("handler still blocked writing to a client that stopped reading")
	}
	select {
	case <-upstreamCancelled:
		entries := readAuditLinesFromPath(t, auditPath)
		if len(entries) == 0 || entries[len(entries)-1].ErrorKind != "client_write_error" {
			t.Fatalf("stalled write not reported: %+v", entries)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("upstream request context was not cancelled after the handler gave up")
	}
}

// The write deadline is armed per write and must be cleared afterwards. The
// server never resets it when WriteTimeout is 0, so a leftover deadline would
// kill the NEXT request on the same keep-alive connection once it expired.
func TestWriteDeadlineClearedForKeepAliveReuse(t *testing.T) {
	for _, tc := range []struct{ name, contentType, body string }{
		{"sse", "text/event-stream", "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n"},
		{"json", "application/json", `{"jsonrpc":"2.0","id":1,"result":{}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _, _ := idRig(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", tc.contentType)
				_, _ = io.WriteString(w, tc.body)
			})
			h.writeStallTimeout = 150 * time.Millisecond
			gw := httptest.NewServer(h)
			t.Cleanup(gw.Close)

			client := &http.Client{Transport: &http.Transport{}}
			t.Cleanup(client.CloseIdleConnections)
			const req = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{}}}`
			do := func() (reused bool, body string) {
				httpReq, _ := http.NewRequest("POST", gw.URL+"/mcp", bytes.NewBufferString(req))
				httpReq.Header.Set("Content-Type", "application/json")
				httpReq = httpReq.WithContext(httptrace.WithClientTrace(httpReq.Context(), &httptrace.ClientTrace{
					GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused },
				}))
				resp, err := client.Do(httpReq)
				if err != nil {
					t.Fatalf("request: %v", err)
				}
				b, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil {
					t.Fatalf("reading response: %v", err)
				}
				return reused, string(b)
			}
			do()
			time.Sleep(400 * time.Millisecond) // well past the stall timeout
			reused, body := do()
			if !reused {
				t.Fatal("second request did not reuse the connection; test is not exercising the leftover deadline")
			}
			if !strings.Contains(body, `"id":1`) {
				t.Fatalf("second response body=%q", body)
			}
		})
	}
}
