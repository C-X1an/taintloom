// Package flow implements a finite possible-information-flow graph kernel.
// A complete result is relative to this graph, not to an arbitrary program.
package flow

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"unicode/utf8"
)

const (
	MaxBytes   = 16 << 20
	MaxNodes   = 100000
	MaxEdges   = 400000
	MaxSources = 128
	MaxLabels  = 32
)

// Node describes a transfer, origin, or observation in the supplied graph.
type Node struct {
	ID      string   `json:"id"`
	Kind    string   `json:"kind"`
	Labels  []string `json:"labels,omitempty"`
	Cleans  []string `json:"cleans,omitempty"`
	Accepts []string `json:"accepts,omitempty"`
}

type Edge struct {
	From string `json:"from"`
	To   string `json:"to"`
}
type Graph struct {
	Version int    `json:"version"`
	Nodes   []Node `json:"nodes"`
	Edges   []Edge `json:"edges"`
}

var idPattern = regexp.MustCompile(`^[A-Za-z0-9_.:/-]{1,128}$`)
var categoryPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// Decode rejects oversized, ambiguous, malformed, or out-of-contract input.
func Decode(r io.Reader) (Graph, error) {
	var g Graph
	b, err := io.ReadAll(io.LimitReader(r, MaxBytes+1))
	if err != nil {
		return g, errors.New("cannot read graph")
	}
	if len(b) > MaxBytes {
		return g, errors.New("graph exceeds byte limit")
	}
	if !utf8.Valid(b) {
		return g, errors.New("graph is not valid UTF-8")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err = uniqueValue(d, 0); err != nil {
		return g, err
	}
	if _, err = d.Token(); err != io.EOF {
		return g, errors.New("trailing JSON value or malformed suffix")
	}
	if err = exactKeys(b); err != nil {
		return g, err
	}
	d = json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err = d.Decode(&g); err != nil {
		return g, errors.New("invalid graph JSON fields or types")
	}
	if err = g.Validate(); err != nil {
		return Graph{}, err
	}
	return g, nil
}

// exactKeys rejects case variants accepted by encoding/json's field matching.
func exactKeys(b []byte) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(b, &top); err != nil || top == nil {
		return errors.New("graph must be an object")
	}
	allowed := map[string]bool{"version": true, "nodes": true, "edges": true}
	for key := range top {
		if !allowed[key] {
			return errors.New("unknown graph field")
		}
	}
	for field, fields := range map[string]map[string]bool{
		"nodes": {"id": true, "kind": true, "labels": true, "cleans": true, "accepts": true},
		"edges": {"from": true, "to": true},
	} {
		raw, ok := top[field]
		if !ok {
			continue
		}
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return errors.New("graph array must not be null")
		}
		var rows []map[string]json.RawMessage
		if err := json.Unmarshal(raw, &rows); err != nil {
			return errors.New("invalid graph array")
		}
		for _, row := range rows {
			if row == nil {
				return errors.New("null graph item")
			}
			for key, val := range row {
				if !fields[key] {
					return errors.New("unknown graph item field")
				}
				if bytes.Equal(bytes.TrimSpace(val), []byte("null")) {
					return errors.New("null graph item field")
				}
			}
		}
	}
	return nil
}

// uniqueValue consumes one JSON value, checking object key uniqueness before
// encoding/json's ordinary last-key-wins decoding can erase ambiguity.
func uniqueValue(d *json.Decoder, depth int) error {
	if depth > 64 {
		return errors.New("JSON exceeds depth limit")
	}
	token, err := d.Token()
	if err != nil {
		return errors.New("invalid JSON")
	}
	if token == nil {
		return errors.New("null JSON value is not permitted in graph")
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return errors.New("invalid object key")
			}
			s, ok := key.(string)
			if !ok || seen[s] {
				return errors.New("duplicate or invalid object key")
			}
			seen[s] = true
			if err = uniqueValue(d, depth+1); err != nil {
				return err
			}
		}
		close, err := d.Token()
		if err != nil || close != json.Delim('}') {
			return errors.New("invalid object close")
		}
	case '[':
		for d.More() {
			if err = uniqueValue(d, depth+1); err != nil {
				return err
			}
		}
		close, err := d.Token()
		if err != nil || close != json.Delim(']') {
			return errors.New("invalid array close")
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}
	return nil
}

func validCategories(values []string) bool {
	if len(values) > MaxLabels {
		return false
	}
	seen := map[string]bool{}
	for _, s := range values {
		if !categoryPattern.MatchString(s) || seen[s] {
			return false
		}
		seen[s] = true
	}
	return true
}

func (g Graph) Validate() error {
	if g.Version != 1 {
		return errors.New("unsupported graph version")
	}
	if len(g.Nodes) > MaxNodes || len(g.Edges) > MaxEdges {
		return errors.New("graph exceeds structural limits")
	}
	ids := make(map[string]bool, len(g.Nodes))
	sources := 0
	for _, n := range g.Nodes {
		if !idPattern.MatchString(n.ID) || ids[n.ID] {
			return errors.New("invalid or duplicate node identifier")
		}
		ids[n.ID] = true
		if !validCategories(n.Labels) || !validCategories(n.Cleans) || !validCategories(n.Accepts) {
			return errors.New("invalid category list")
		}
		switch n.Kind {
		case "source":
			sources++
			if len(n.Labels) == 0 || len(n.Cleans) > 0 || len(n.Accepts) > 0 {
				return errors.New("invalid source fields")
			}
		case "sanitize":
			if len(n.Cleans) == 0 || len(n.Labels) > 0 || len(n.Accepts) > 0 {
				return errors.New("invalid sanitizer fields")
			}
		case "sink":
			if len(n.Labels) > 0 || len(n.Cleans) > 0 {
				return errors.New("invalid sink fields")
			}
		case "flow", "unknown", "constant":
			if len(n.Labels) > 0 || len(n.Cleans) > 0 || len(n.Accepts) > 0 {
				return errors.New("non-applicable node fields")
			}
		default:
			return errors.New("unknown node kind")
		}
	}
	if sources > MaxSources {
		return fmt.Errorf("graph exceeds source limit %d", MaxSources)
	}
	for _, e := range g.Edges {
		if !ids[e.From] || !ids[e.To] {
			return errors.New("edge endpoint does not exist")
		}
	}
	return nil
}

// indexed builds immutable sorted indexes, without mutating caller slices.
func (g Graph) indexed() (map[string]Node, map[string][]string, []string) {
	nodes := make(map[string]Node, len(g.Nodes))
	adj := make(map[string][]string, len(g.Nodes))
	ids := make([]string, 0, len(g.Nodes))
	for _, n := range g.Nodes {
		nodes[n.ID] = n
		ids = append(ids, n.ID)
	}
	for _, e := range g.Edges {
		adj[e.From] = append(adj[e.From], e.To)
	}
	for id, a := range adj {
		sort.Strings(a)
		out := a[:0]
		for _, v := range a {
			if len(out) == 0 || out[len(out)-1] != v {
				out = append(out, v)
			}
		}
		adj[id] = out
	}
	sort.Strings(ids)
	return nodes, adj, ids
}
