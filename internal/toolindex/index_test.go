package toolindex

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
)

func TestIndex_DropsInvalidAndDuplicateCatalogEntries(t *testing.T) {
	idx := New()
	idx.Replace([]Tool{
		{Name: "good_tool"},
		{Name: ""}, // empty name
		{Name: strings.Repeat("n", MaxToolNameBytes+1)}, // oversized name
		{Name: "long_description", Description: strings.Repeat("d", MaxToolDescriptionBytes+1)},
		{Name: "bad_schema", InputSchema: json.RawMessage(`{not json`)},
		{Name: "big_schema", InputSchema: json.RawMessage(`"` + strings.Repeat("s", MaxToolSchemaBytes) + `"`)},
		{Name: "good_tool", Description: "duplicate name"}, // duplicate, first wins
	})

	if got := idx.Len(); got != 1 {
		t.Fatalf("Len=%d, want 1 valid tool (indexed=%v)", got, idx.Search("", 0))
	}
	if got := idx.Dropped(); got != 6 {
		t.Fatalf("Dropped=%d, want 6", got)
	}
	hits := idx.Search("good", 10)
	if len(hits) != 1 || hits[0].Description != "" {
		t.Fatalf("search returned %v, want the first (description-less) good_tool", hits)
	}

	// A later valid replacement clears prior dropped state.
	idx.Replace([]Tool{{Name: "only_tool"}})
	if idx.Dropped() != 0 || idx.Len() != 1 {
		t.Fatalf("after valid Replace: Dropped=%d Len=%d, want 0/1", idx.Dropped(), idx.Len())
	}
}

func TestIndex_KeywordMatch(t *testing.T) {
	idx := New()
	idx.Replace([]Tool{
		{Name: "fs_read", Description: "Read a file from local disk"},
		{Name: "fs_write", Description: "Write bytes to a file path"},
		{Name: "git_log", Description: "Show git commit history"},
	})
	hits := idx.Search("read file", 10)
	if len(hits) < 1 {
		t.Fatalf("no hits: %v", hits)
	}
	if hits[0].Name != "fs_read" {
		t.Fatalf("top hit=%q want fs_read", hits[0].Name)
	}
}

func TestIndex_StableOrdering(t *testing.T) {
	idx := New()
	idx.Replace([]Tool{
		{Name: "z_tool", Description: "read"},
		{Name: "a_tool", Description: "read"},
		{Name: "m_tool", Description: "read"},
	})
	hits := idx.Search("read", 10)
	if len(hits) != 3 {
		t.Fatalf("want 3 hits, got %d", len(hits))
	}
	// tied scores, alphabetical
	if hits[0].Name != "a_tool" || hits[1].Name != "m_tool" || hits[2].Name != "z_tool" {
		t.Fatalf("ordering broken: %v", names(hits))
	}
}

func TestIndex_Limit(t *testing.T) {
	idx := New()
	var tools []Tool
	for i := 0; i < 50; i++ {
		tools = append(tools, Tool{Name: tnamed(i), Description: "common"})
	}
	idx.Replace(tools)
	hits := idx.Search("common", 5)
	if len(hits) != 5 {
		t.Fatalf("want 5, got %d", len(hits))
	}
}

func TestIndex_EmptyQueryAlphaOrdered(t *testing.T) {
	idx := New()
	idx.Replace([]Tool{
		{Name: "git_log"}, {Name: "fs_read"}, {Name: "git_diff"}, {Name: "fs_write"},
	})
	hits := idx.Search("", 0)
	if len(hits) != 4 {
		t.Fatalf("want all 4, got %d", len(hits))
	}
	want := []string{"fs_read", "fs_write", "git_diff", "git_log"}
	for i, n := range want {
		if hits[i].Name != n {
			t.Fatalf("hits[%d]=%q want %q", i, hits[i].Name, n)
		}
	}
}

func TestIndex_NoMatchReturnsEmpty(t *testing.T) {
	idx := New()
	idx.Replace([]Tool{{Name: "fs_read", Description: "read a file"}})
	hits := idx.Search("nonexistent", 10)
	if len(hits) != 0 {
		t.Fatalf("want 0 hits, got %v", names(hits))
	}
}

func TestIndex_ConcurrentReplaceAndSearch(t *testing.T) {
	idx := New()
	idx.Replace([]Tool{{Name: "fs_read"}})
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(2)
		go func() { defer wg.Done(); _ = idx.Search("read", 5) }()
		go func() { defer wg.Done(); idx.Replace([]Tool{{Name: "fs_write"}, {Name: "git_log"}}) }()
	}
	wg.Wait()
	// no race detected = pass
}

func TestIndex_RawBytes(t *testing.T) {
	idx := New()
	if idx.RawBytes() != 0 {
		t.Fatal("empty index should have 0 raw bytes")
	}
	schema := json.RawMessage(`{"type":"object","properties":{"x":{"type":"string"}}}`)
	idx.Replace([]Tool{{Name: "fs_read", Description: "read", InputSchema: schema}})
	if idx.RawBytes() <= 0 {
		t.Fatal("expected RawBytes > 0 after Replace")
	}
}

func TestIndex_Len(t *testing.T) {
	idx := New()
	if idx.Len() != 0 {
		t.Fatal("empty len")
	}
	idx.Replace([]Tool{{Name: "a"}, {Name: "b"}, {Name: "c"}})
	if idx.Len() != 3 {
		t.Fatalf("len=%d", idx.Len())
	}
}

// helpers
func names(ts []Tool) []string {
	out := make([]string, len(ts))
	for i, t := range ts {
		out[i] = t.Name
	}
	return out
}

func tnamed(i int) string {
	return "tool_" + strings.Repeat("x", 1) + string(rune('a'+i%26)) + string(rune('0'+i/26%10))
}
