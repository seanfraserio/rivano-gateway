package proxy

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/config"
)

var sseEndings = []struct{ name, sep string }{{"LF", "\n"}, {"CR", "\r"}, {"CRLF", "\r\n"}}

// Raw deliberately canonicalizes terminators so CR events dispatch immediately;
// compare every field/comment/control byte, not the original line endings.
func canonicalSSERaw(raw string) string {
	return strings.ReplaceAll(strings.ReplaceAll(raw, "\r\n", "\n"), "\r", "\n")
}

// A complete CR-terminated event must dispatch even if the peer remains quiet.
// Splitting every CRLF across writes also exercises the optional LF across Next.
func TestSSELineEndingsStreaming(t *testing.T) {
	for _, fragmentedCRLF := range []bool{false, true} {
		t.Run(fmt.Sprintf("fragmentedCRLF=%v", fragmentedCRLF), func(t *testing.T) {
			r, w := io.Pipe()
			defer r.Close()
			defer w.Close()
			s := NewScanner(r, 1024)
			type result struct {
				f   *Frame
				err error
			}
			results := make(chan result, 1)
			next := func() { go func() { f, err := s.Next(); results <- result{f, err} }() }
			await := func(wantID, wantData string) {
				t.Helper()
				select {
				case got := <-results:
					if got.err != nil || got.f == nil || got.f.ID != wantID || string(got.f.Data) != wantData {
						t.Fatalf("got=%+v err=%v; want id=%q data=%q", got.f, got.err, wantID, wantData)
					}
				case <-time.After(2 * time.Second):
					t.Fatal("Next blocked after complete CR event without extra byte or EOF")
				}
			}
			writeDone := make(chan error, 1)
			go func() {
				parts := []string{"id: 42\r", "retry: 1000\r", "\r"}
				for i, part := range parts {
					if fragmentedCRLF && i > 0 {
						part = "\n" + part
					}
					if _, err := io.WriteString(w, part); err != nil {
						writeDone <- err
						return
					}
				}
				writeDone <- nil
			}()
			next()
			await("42", "")
			if err := <-writeDone; err != nil {
				t.Fatal(err)
			}
			next()
			go func() {
				prefix := ""
				if fragmentedCRLF {
					prefix = "\n"
				}
				_, err := io.WriteString(w, prefix+"id: 43\rdata: hello\r\r")
				writeDone <- err
			}()
			await("43", "hello")
			if err := <-writeDone; err != nil {
				t.Fatal(err)
			}
			next()
			go func() { _ = w.Close() }()
			select {
			case got := <-results:
				if got.f != nil || got.err != io.EOF {
					t.Fatalf("extra frame=%+v err=%v", got.f, got.err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("Next blocked at EOF")
			}
		})
	}
}

func TestSSELineEndingsExactRawLimits(t *testing.T) {
	for _, ending := range sseEndings {
		for _, delta := range []int{-1, 0, 1} {
			t.Run(fmt.Sprintf("%s/%d", ending.name, delta), func(t *testing.T) {
				const limit = 32
				body := ":" + strings.Repeat("x", limit+delta-1-2*len(ending.sep)) + ending.sep + ending.sep
				s := NewScanner(&sseChunkReader{r: strings.NewReader(body), size: 1}, 1024)
				s.maxRaw = limit
				_, err := s.Next()
				// The optional LF after a dispatched CR may only arrive on the
				// next call. It still belongs to the preceding frame's wire cap.
				if err == nil {
					_, err = s.Next()
				}
				if delta > 0 {
					if err == nil || !strings.Contains(err.Error(), "frame bytes exceed") {
						t.Fatalf("err=%v", err)
					}
				} else if err != io.EOF {
					t.Fatalf("err=%v", err)
				}
			})
		}
	}
}

func TestSSELineEndingsAdjacentTerminators(t *testing.T) {
	// Each suffix has exactly two line endings, not one and not three.
	// In particular, CRLF consumes only its own LF, never a following blank.
	for _, suffix := range []string{"\r\n\n", "\r\r\n", "\r\n\r", "\n\r\n", "\r\r", "\n\n"} {
		t.Run(fmt.Sprintf("%q", suffix), func(t *testing.T) {
			body := "id: 42" + suffix + "\rdata: hello\r\r"
			frames, err := readAllFrames(&sseChunkReader{r: strings.NewReader(body), size: 1})
			if err != nil || len(frames) != 3 {
				t.Fatalf("frames=%+v err=%v", frames, err)
			}
			if frames[0].ID != "42" || string(frames[0].Raw) != "id: 42\n\n" || string(frames[1].Raw) != "\n" || string(frames[2].Data) != "hello" {
				t.Fatalf("frames=%+v", frames)
			}
		})
	}
}

func TestSSELineEndingsScanner(t *testing.T) {
	for _, ending := range sseEndings {
		for _, chunk := range []int{0, 1, 2, 32768} {
			t.Run(fmt.Sprintf("%s/chunk%d", ending.name, chunk), func(t *testing.T) {
				control := strings.Join([]string{": heartbeat", "id: 42", "retry: 1000", "unknown: ignored", "", ""}, ending.sep)
				event := strings.Join([]string{"event: message", "id: 43", "data: {\"jsonrpc\":\"2.0\",", "data: \"method\":\"ping\"}", "", ""}, ending.sep)
				var r io.Reader = strings.NewReader(control + event)
				if chunk > 0 {
					r = &sseChunkReader{r: r, size: chunk}
				}
				frames, err := readAllFrames(r)
				if err != nil || len(frames) != 2 {
					t.Fatalf("frames=%+v err=%v", frames, err)
				}
				if frames[0].ID != "42" || len(frames[0].Data) != 0 || string(frames[0].Raw) != canonicalSSERaw(control) {
					t.Fatalf("control=%+v raw=%q", frames[0], frames[0].Raw)
				}
				if frames[1].ID != "43" || frames[1].Event != "message" || frames[1].Envelope == nil || frames[1].Envelope.Method != "ping" || string(frames[1].Raw) != canonicalSSERaw(event) {
					t.Fatalf("event=%+v raw=%q", frames[1], frames[1].Raw)
				}
			})
		}
	}
}

type sseChunkReader struct {
	r    io.Reader
	size int
}

func (r *sseChunkReader) Read(p []byte) (int, error) {
	if len(p) > r.size {
		p = p[:r.size]
	}
	return r.r.Read(p)
}

func TestSSELineEndingsBufferBoundary(t *testing.T) {
	for _, offset := range []int{-1, 0, 1} {
		t.Run(fmt.Sprint(offset), func(t *testing.T) {
			body := ":" + strings.Repeat("x", (32<<10)-2+offset) + "\r\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"ping\"}\r\n\r\n"
			frames, err := readAllFrames(iotest.HalfReader(strings.NewReader(body)))
			if err != nil || len(frames) != 1 || frames[0].Envelope == nil || string(frames[0].Raw) != canonicalSSERaw(body) {
				t.Fatalf("frames=%+v err=%v", frames, err)
			}
		})
	}
}

func TestSSELineEndingsLimits(t *testing.T) {
	for _, ending := range sseEndings {
		t.Run(ending.name, func(t *testing.T) {
			for _, prefix := range []string{":", "unknown:", "data:"} {
				body := prefix + strings.Repeat("x", 2<<20) + ending.sep + ending.sep
				r := &sseCountingReader{r: strings.NewReader(body)}
				_, err := NewScanner(r, 1024).Next()
				if err == nil || !strings.Contains(err.Error(), "frame bytes exceed") || r.n > 1024+maxSSEFrameOverheadBytes+(32<<10) {
					t.Fatalf("prefix=%q err=%v read=%d", prefix, err, r.n)
				}
			}
			_, err := NewScanner(strings.NewReader("data: "+strings.Repeat("x", 1025)+ending.sep+ending.sep), 1024).Next()
			if err == nil || !strings.Contains(err.Error(), "frame data exceeds") {
				t.Fatalf("err=%v", err)
			}
			body := strings.Repeat(": small"+ending.sep, 10000) + ending.sep
			_, err = NewScanner(strings.NewReader(body), 1024).Next()
			if err == nil || !strings.Contains(err.Error(), "frame bytes exceed") {
				t.Fatalf("multiline raw cap err=%v", err)
			}
		})
	}
}

func TestSSELineEndingsPolicy(t *testing.T) {
	payload := `{"jsonrpc":"2.0","id":2,"method":"elicitation/create","params":{"message":"REVIEW_FORBIDDEN"}}`
	cases := []struct{ name, frame string }{}
	for _, ending := range sseEndings {
		for _, prefix := range []string{": heartbeat", "unknown: ignored", "id: 43", "retry: 1000"} {
			cases = append(cases, struct{ name, frame string }{ending.name + "/" + prefix, prefix + ending.sep + "data: " + payload + ending.sep + ending.sep})
		}
	}
	cases = append(cases, struct{ name, frame string }{"mixed repro", ": heartbeat\rdata: " + payload + "\r\r\n\n"})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			controls := ": keepalive\rid: 42\rretry: 1000\r\r"
			allowed := "data: {\"jsonrpc\":\"2.0\",\"method\":\"ping\"}\n\n"
			up := sseUpstream(t, controls+tc.frame+allowed)
			h, path := buildHandlerWithSSE(t, up.URL, []config.Rule{{ID: "deny-elicitation", Action: "deny", When: config.Match{Direction: "server_to_client", Method: "elicitation/create"}}})
			defer h.Close()
			rr := serveSSE(h)
			out := rr.Body.String()
			if rr.Code != 200 || strings.Contains(out, "REVIEW_FORBIDDEN") || !strings.Contains(out, allowed) || !strings.HasPrefix(out, canonicalSSERaw(controls)) {
				t.Errorf("status=%d output=%q", rr.Code, out)
			}
			found := false
			for _, e := range readAuditLinesFromPath(t, path) {
				if e.Action == "deny_frame" && e.RuleID == "deny-elicitation" && e.Direction == "server_to_client" {
					found = true
				}
			}
			if !found {
				t.Error("missing deny audit")
			}
		})
	}
}

func TestSSELineEndingsRewrite(t *testing.T) {
	for _, ending := range sseEndings {
		t.Run(ending.name, func(t *testing.T) {
			raw := strings.Join([]string{": keepalive", "id: 42", "retry: 1000", "unknown: ignored", "event: message", "data: OLD", "data: SECRET", "", ""}, ending.sep)
			// A literal CR in replacement data must remain data, never a new SSE field.
			got := rewriteFrameData([]byte(raw), []byte("new\rdata: injected\r\nlast\nend"))
			want := ": keepalive\nid: 42\nretry: 1000\nunknown: ignored\nevent: message\ndata: new\ndata: data: injected\ndata: last\ndata: end\n\n"
			if !bytes.Equal(got, []byte(want)) {
				t.Fatalf("got=%q want=%q", got, want)
			}
		})
	}
}
