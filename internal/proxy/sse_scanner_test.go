package proxy

import (
	"errors"
	"io"
	"strings"
	"testing"
)

func readAllFrames(r io.Reader) ([]Frame, error) {
	s := NewScanner(r, 0)
	var out []Frame
	for {
		f, err := s.Next()
		if f != nil {
			out = append(out, *f)
		}
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return out, err
		}
	}
}

func TestSSEScanner_ParsesFrames(t *testing.T) {
	body := "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"elicitation/create\",\"params\":{\"prompt\":\"name?\"}}\n\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{}}\n\n"
	frames, err := readAllFrames(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 2 {
		t.Fatalf("frames=%d", len(frames))
	}
	if frames[0].Envelope == nil || frames[0].Envelope.Method != "elicitation/create" {
		t.Fatalf("frame 0 method missing: %+v", frames[0])
	}
	if frames[1].Envelope != nil {
		// result frame; mcp.Parse rejects no-method, so Envelope should be nil
		t.Fatalf("frame 1 envelope should be nil for result frame: %+v", frames[1])
	}
}

func TestSSEScanner_HandlesMultilineData(t *testing.T) {
	body := "data: {\"jsonrpc\":\"2.0\",\n" +
		"data:  \"id\":1,\n" +
		"data:  \"method\":\"ping\"\n" +
		"data: }\n\n"
	frames, err := readAllFrames(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 1 {
		t.Fatalf("want 1 frame, got %d", len(frames))
	}
	if frames[0].Envelope == nil {
		t.Fatalf("envelope nil; data=%q", frames[0].Data)
	}
	if frames[0].Envelope.Method != "ping" {
		t.Fatalf("method=%q", frames[0].Envelope.Method)
	}
}

func TestSSEScanner_IgnoresComments(t *testing.T) {
	body := ": this is a comment\n: another\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n\n"
	frames, err := readAllFrames(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 1 {
		t.Fatalf("want 1 frame, got %d", len(frames))
	}
	if frames[0].Envelope == nil || frames[0].Envelope.Method != "ping" {
		t.Fatalf("envelope: %+v", frames[0])
	}
}

func TestSSEScanner_RejectsOversizeFrame(t *testing.T) {
	big := strings.Repeat("x", 100)
	var b strings.Builder
	b.WriteString("data: ")
	for i := 0; i < 50; i++ {
		b.WriteString(big)
	} // 5000 bytes
	b.WriteString("\n\n")
	s := NewScanner(strings.NewReader(b.String()), 1024) // 1 KiB cap
	_, err := s.Next()
	if err == nil {
		t.Fatal("want oversize error")
	}
	if !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("err=%v", err)
	}
}

type sseCountingReader struct {
	r io.Reader
	n int
}

func (r *sseCountingReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	r.n += n
	return n, err
}

func TestSSEScanner_RejectsOversizeCommentLineWithoutReadingItAll(t *testing.T) {
	body := ":" + strings.Repeat("x", 2<<20) + "\n\n"
	r := &sseCountingReader{r: strings.NewReader(body)}
	s := NewScanner(r, 1024)
	_, err := s.Next()
	if err == nil || !strings.Contains(err.Error(), "frame bytes exceed") {
		t.Fatalf("err=%v, want frame-bytes oversize error", err)
	}
	if r.n >= len(body)/2 {
		t.Fatalf("scanner read %d of %d bytes before rejecting oversized line", r.n, len(body))
	}
}

func TestSSEScanner_BoundsCompletedCommentOnlyEvents(t *testing.T) {
	var body strings.Builder
	for range 100 {
		body.WriteString(":" + strings.Repeat("k", 1024) + "\n\n")
	}
	body.WriteString("data: {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n\n")
	s := NewScanner(strings.NewReader(body.String()), 1024)
	for range 100 {
		f, err := s.Next()
		if err != nil || f.Envelope != nil || len(f.Raw) != 1027 {
			t.Fatalf("comment frame=%+v err=%v", f, err)
		}
	}
	f, err := s.Next()
	if err != nil {
		t.Fatal(err)
	}
	if f.Envelope == nil || f.Envelope.Method != "ping" {
		t.Fatalf("envelope=%+v want ping", f.Envelope)
	}
}

func TestSSEScanner_ForwardsIDOnlyControlBlock(t *testing.T) {
	body := "id: 42\n\n"
	s := NewScanner(strings.NewReader(body), 1024)
	f, err := s.Next()
	if err != nil {
		t.Fatal(err)
	}
	if f.ID != "42" || len(f.Data) != 0 || string(f.Raw) != body {
		t.Fatalf("frame=%+v raw=%q want id-only control block", f, f.Raw)
	}
}

func TestSSEScanner_HandlesCRLFLineEndings(t *testing.T) {
	body := "event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\r\n\r\n"
	frames, err := readAllFrames(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 1 || frames[0].Envelope == nil {
		t.Fatalf("frames=%v", frames)
	}
	if frames[0].Envelope.Method != "ping" {
		t.Fatalf("method=%q", frames[0].Envelope.Method)
	}
}

func TestSSEScanner_NonJSONRPCDataLeavesEnvelopeNil(t *testing.T) {
	body := "data: hello world\n\ndata: {\"not\":\"jsonrpc\"}\n\n"
	frames, err := readAllFrames(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 2 {
		t.Fatalf("want 2 frames, got %d", len(frames))
	}
	if frames[0].Envelope != nil {
		t.Fatal("envelope should be nil for non-JSON data")
	}
	if frames[1].Envelope != nil {
		t.Fatal("envelope should be nil for non-JSON-RPC JSON")
	}
}

func TestSSEScanner_EmptyStream(t *testing.T) {
	frames, err := readAllFrames(strings.NewReader(""))
	if err != nil {
		t.Fatalf("clean EOF should not error: %v", err)
	}
	if len(frames) != 0 {
		t.Fatalf("want 0 frames, got %d", len(frames))
	}
}

func TestSSEScanner_PreservesRawBytes(t *testing.T) {
	body := "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n\n"
	frames, err := readAllFrames(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 1 {
		t.Fatalf("frames=%d", len(frames))
	}
	if string(frames[0].Raw) != body {
		t.Fatalf("Raw mismatch:\n got: %q\nwant: %q", frames[0].Raw, body)
	}
}
