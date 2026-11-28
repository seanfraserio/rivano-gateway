package toolindex

import (
	"encoding/json"
	"sort"
	"strings"
	"sync"
)

// Tool is a single MCP tool entry held in the index.
// Upstream is the logical upstream name and is intentionally excluded from
// JSON serialization so it is never exposed to clients.
type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
	Upstream    string          `json:"-"`
}

// Catalog bounds. Tool entries are upstream-supplied metadata that the gateway
// re-advertises to every caller in synthesize mode, so a malformed, unbounded or
// duplicate entry must not enter the shared index: an oversized description or
// schema would be echoed into search results, and an empty name is unusable as
// catalog metadata. Entries outside these bounds are dropped (never truncated)
// and counted by Dropped.
const (
	MaxToolNameBytes        = 256
	MaxToolDescriptionBytes = 16 << 10
	MaxToolSchemaBytes      = 1 << 20
)

// Index is a concurrent-safe keyword search index over a flat list of Tools.
// Replace atomically swaps the entire tool list; Search reads under a read lock.
type Index struct {
	mu       sync.RWMutex
	tools    []Tool
	tokens   [][]string // parallel to tools; pre-computed at Replace time
	rawBytes int
	dropped  int
}

// New returns an empty, ready-to-use Index.
func New() *Index { return &Index{} }

// validCatalogTool reports whether t is safe to advertise through synthesized
// discovery. Bounds are byte counts; the schema must also be valid JSON so a
// search result can embed it without producing an unparseable payload.
func validCatalogTool(t Tool) bool {
	if t.Name == "" || len(t.Name) > MaxToolNameBytes {
		return false
	}
	if len(t.Description) > MaxToolDescriptionBytes {
		return false
	}
	if len(t.InputSchema) > MaxToolSchemaBytes {
		return false
	}
	return len(t.InputSchema) == 0 || json.Valid(t.InputSchema)
}

// Replace atomically swaps the indexed tool list.
// It tokenizes each tool's name and description upfront so Search is read-only.
// Invalid or duplicate-name entries are dropped rather than indexed.
func (i *Index) Replace(tools []Tool) {
	accepted := make([]Tool, 0, len(tools))
	seen := make(map[string]struct{}, len(tools))
	dropped := 0
	for _, t := range tools {
		if !validCatalogTool(t) {
			dropped++
			continue
		}
		if _, ok := seen[t.Name]; ok {
			dropped++
			continue
		}
		seen[t.Name] = struct{}{}
		accepted = append(accepted, t)
	}

	newTokens := make([][]string, len(accepted))
	raw := 0
	for k, t := range accepted {
		newTokens[k] = tokenize(t.Name + " " + t.Description)
		raw += len(t.Name) + len(t.Description) + len(t.InputSchema)
	}

	i.mu.Lock()
	i.tools = accepted
	i.tokens = newTokens
	i.rawBytes = raw
	i.dropped = dropped
	i.mu.Unlock()
}

// Dropped returns how many entries the last Replace refused (invalid bounds,
// malformed schema, or a duplicate name). Useful for upstream telemetry.
func (i *Index) Dropped() int {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.dropped
}

// Len returns the number of tools currently indexed.
func (i *Index) Len() int {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return len(i.tools)
}

// RawBytes returns an approximate byte count of the indexed content, useful
// for telemetry (name + description + inputSchema lengths summed).
func (i *Index) RawBytes() int {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.rawBytes
}

// Search tokenizes query and returns up to limit tools ranked by keyword
// overlap (descending), with ties broken alphabetically by name.
// limit ≤ 0 means no limit. An empty query returns all tools sorted
// alphabetically by name.
func (i *Index) Search(query string, limit int) []Tool {
	q := tokenize(query)

	i.mu.RLock()
	defer i.mu.RUnlock()

	type scored struct {
		idx   int
		score int
	}
	out := make([]scored, 0, len(i.tools))

	if len(q) == 0 {
		// Empty query: include all tools; score=0, will sort alphabetically below.
		for k := range i.tools {
			out = append(out, scored{k, 0})
		}
	} else {
		for k, toks := range i.tokens {
			s := overlap(q, toks)
			if s == 0 {
				continue
			}
			out = append(out, scored{k, s})
		}
	}

	sort.Slice(out, func(a, b int) bool {
		if out[a].score != out[b].score {
			return out[a].score > out[b].score
		}
		return i.tools[out[a].idx].Name < i.tools[out[b].idx].Name
	})

	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}

	res := make([]Tool, len(out))
	for k, s := range out {
		res[k] = i.tools[s.idx]
	}
	return res
}

// tokenize lowercases s and splits on any character that is not a-z or 0-9.
// Underscores, hyphens, dots, etc. are all treated as separators, so
// "fs_read_file" becomes ["fs", "read", "file"].
func tokenize(s string) []string {
	s = strings.ToLower(s)
	return strings.FieldsFunc(s, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
	})
}

// overlap counts how many tokens from a appear in b (set semantics on b).
func overlap(a, b []string) int {
	set := make(map[string]struct{}, len(b))
	for _, x := range b {
		set[x] = struct{}{}
	}
	n := 0
	for _, x := range a {
		if _, ok := set[x]; ok {
			n++
		}
	}
	return n
}
