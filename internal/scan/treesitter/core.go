// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

//go:build cgo

package treesitter

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"unsafe"

	sitter "github.com/tree-sitter/go-tree-sitter"
	tsgo "github.com/tree-sitter/tree-sitter-go/bindings/go"
	tsjava "github.com/tree-sitter/tree-sitter-java/bindings/go"
	tspython "github.com/tree-sitter/tree-sitter-python/bindings/go"
	tsrust "github.com/tree-sitter/tree-sitter-rust/bindings/go"

	"github.com/radumarias/pqcscope/internal/finding"
	cat "github.com/radumarias/pqcscope/internal/scan/java"
)

// Available reports whether the tree-sitter layer was compiled in (it needs cgo).
const Available = true

// grammar holds one language and its compiled query. Queries are compiled
// once and shared; cursors and parsers are per call.
type grammar struct {
	name   string
	ptr    func() unsafe.Pointer
	source string

	once  sync.Once
	lang  *sitter.Language
	query *sitter.Query
	names []string
	err   error
}

func (g *grammar) load() error {
	g.once.Do(func() {
		g.lang = sitter.NewLanguage(g.ptr())
		q, qerr := sitter.NewQuery(g.lang, g.source)
		if qerr != nil {
			g.err = fmt.Errorf("%s query: %s (row %d, col %d)", g.name, qerr.Message, qerr.Row, qerr.Column)
			return
		}
		g.query = q
		g.names = q.CaptureNames()
	})
	return g.err
}

var (
	rustGrammar   = &grammar{name: "rust", ptr: tsrust.Language, source: rustQuery}
	goGrammar     = &grammar{name: "go", ptr: tsgo.Language, source: goQuery}
	javaGrammar   = &grammar{name: "java", ptr: tsjava.Language, source: javaQuery}
	pythonGrammar = &grammar{name: "python", ptr: tspython.Language, source: pythonQuery}
)

// match is one query match with its captures keyed by name. Matches are
// processed in source order (outer nodes first), which is what variable
// tracking and "consumed" argument handling rely on.
type match struct {
	pattern int
	start   uint
	caps    map[string]sitter.Node
	all     map[string][]sitter.Node
}

func (m match) node(name string) (sitter.Node, bool) {
	n, ok := m.caps[name]
	return n, ok
}

// run parses src and returns every query match sorted by start byte. The
// returned tree must be closed by the caller.
func run(g *grammar, src []byte) (*sitter.Tree, []match, error) {
	if err := g.load(); err != nil {
		return nil, nil, err
	}
	p := sitter.NewParser()
	defer p.Close()
	if err := p.SetLanguage(g.lang); err != nil {
		return nil, nil, err
	}
	tree := p.Parse(src, nil)
	if tree == nil {
		return nil, nil, fmt.Errorf("%s: parse failed", g.name)
	}
	qc := sitter.NewQueryCursor()
	defer qc.Close()
	var out []match
	ms := qc.Matches(g.query, tree.RootNode(), src)
	for m := ms.Next(); m != nil; m = ms.Next() {
		mm := match{pattern: int(m.PatternIndex), caps: map[string]sitter.Node{}, all: map[string][]sitter.Node{}}
		first := true
		for _, c := range m.Captures {
			name := g.names[c.Index]
			if _, ok := mm.caps[name]; !ok {
				mm.caps[name] = c.Node
			}
			mm.all[name] = append(mm.all[name], c.Node)
			if first || c.Node.StartByte() < mm.start {
				mm.start = c.Node.StartByte()
				first = false
			}
		}
		out = append(out, mm)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].start != out[j].start {
			return out[i].start < out[j].start
		}
		return out[i].pattern < out[j].pattern
	})
	return tree, out, nil
}

// collector accumulates classified records for one file and renders findings.
type collector struct {
	path     string
	lang     string
	src      []byte
	lines    []string
	recs     []*rec
	seen     map[string]int
	consumed map[uint]bool // start bytes of nodes already explained by an outer finding
}

type rec struct {
	rule, title, api, library string
	cls                       cat.Class
	line, col                 int
	note                      string
	hidden                    bool
	start                     uint // start byte of the reported node
}

func newCollector(path, lang string, src []byte) *collector {
	return &collector{
		path: path, lang: lang, src: src,
		lines:    strings.Split(string(src), "\n"),
		seen:     map[string]int{},
		consumed: map[uint]bool{},
	}
}

func (c *collector) text(n sitter.Node) string { return n.Utf8Text(c.src) }

// add records a classification at node n. Duplicate (line, rule, algorithm)
// triples are collapsed.
func (c *collector) add(rule, title, api, library string, cls cat.Class, n sitter.Node) int {
	line, col := int(n.StartPosition().Row)+1, int(n.StartPosition().Column)+1
	key := fmt.Sprintf("%d|%s|%s", line, rule, cls.Algorithm)
	if idx, ok := c.seen[key]; ok {
		return idx
	}
	c.recs = append(c.recs, &rec{rule: rule, title: title, api: api, library: library, cls: cls, line: line, col: col, start: n.StartByte()})
	c.seen[key] = len(c.recs) - 1
	return len(c.recs) - 1
}

func (c *collector) consume(n sitter.Node) { c.consumed[n.StartByte()] = true }

func (c *collector) isConsumed(n sitter.Node) bool { return c.consumed[n.StartByte()] }

// consumeTree marks every named descendant of n as explained.
func (c *collector) consumeTree(n sitter.Node) {
	c.consume(n)
	for i := uint(0); i < n.NamedChildCount(); i++ {
		if ch := n.NamedChild(i); ch != nil {
			c.consumeTree(*ch)
		}
	}
}

func (c *collector) findings() []finding.Finding {
	recs := make([]*rec, 0, len(c.recs))
	for _, r := range c.recs {
		if !r.hidden {
			recs = append(recs, r)
		}
	}
	sort.SliceStable(recs, func(i, j int) bool {
		if recs[i].line != recs[j].line {
			return recs[i].line < recs[j].line
		}
		return recs[i].col < recs[j].col
	})
	out := make([]finding.Finding, 0, len(recs))
	for _, r := range recs {
		out = append(out, cat.BuildFinding(cat.FindingSpec{
			Path: c.path, Lines: c.lines, Language: c.lang,
			Rule: r.rule, Title: r.title, API: r.api, Library: r.library,
			Class: r.cls, Line: r.line, Col: r.col, Note: r.note,
		}))
	}
	return out
}

// namedChildren returns the named children of n.
func namedChildren(n sitter.Node) []sitter.Node {
	out := make([]sitter.Node, 0, n.NamedChildCount())
	for i := uint(0); i < n.NamedChildCount(); i++ {
		if ch := n.NamedChild(i); ch != nil && ch.Kind() != "comment" && ch.Kind() != "line_comment" && ch.Kind() != "block_comment" {
			out = append(out, *ch)
		}
	}
	return out
}

func field(n sitter.Node, name string) (sitter.Node, bool) {
	ch := n.ChildByFieldName(name)
	if ch == nil {
		return sitter.Node{}, false
	}
	return *ch, true
}

func parent(n sitter.Node) (sitter.Node, bool) {
	p := n.Parent()
	if p == nil {
		return sitter.Node{}, false
	}
	return *p, true
}

func lineOf(n sitter.Node) int { return int(n.StartPosition().Row) + 1 }
