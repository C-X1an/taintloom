package flow

import (
	"context"
	"errors"
	"sort"
)

const DefaultWork = 1000000
const MaxWork = 10000000

type Finding struct {
	Source   string   `json:"source"`
	Category string   `json:"category"`
	Sink     string   `json:"sink"`
	Path     []string `json:"path"`
}
type Result struct {
	Version  int       `json:"version"`
	Coverage string    `json:"coverage"`
	Reasons  []string  `json:"reasons"`
	Findings []Finding `json:"findings"`
	Work     int       `json:"work"`
}

func contains(ss []string, s string) bool {
	for _, v := range ss {
		if s == v {
			return true
		}
	}
	return false
}

// Analyze enumerates origin/category facts with a finite BFS worklist. Each
// origin visits each node at most once. Sorted expansion makes witnesses stable.
// Unknown nodes taint coverage even when unreachable: their missing effects may
// include sources or edges absent from the supplied model.
func Analyze(ctx context.Context, g Graph, maxWork int) (Result, error) {
	r := Result{Version: 1, Coverage: "COMPLETE", Reasons: []string{}, Findings: []Finding{}}
	if ctx == nil {
		return r, errors.New("context must not be nil")
	}
	if maxWork <= 0 || maxWork > MaxWork {
		return r, errors.New("work budget outside supported range")
	}
	if err := g.Validate(); err != nil {
		return r, err
	}
	nodes, adj, ids := g.indexed()
	reasons := map[string]bool{}
	for _, id := range ids {
		if nodes[id].Kind == "unknown" {
			reasons["unknown:"+id] = true
		}
	}
	// Cancellation also matters for an empty graph / graph without sources.
	if ctx.Err() != nil {
		reasons["cancelled"] = true
	}
	consume := func() bool {
		if ctx.Err() != nil {
			reasons["cancelled"] = true
			return false
		}
		if r.Work >= maxWork {
			reasons["work_budget"] = true
			return false
		}
		r.Work++
		return true
	}
	stopped := len(reasons) > 0 && reasons["cancelled"]
	for _, origin := range ids {
		if stopped {
			break
		}
		source := nodes[origin]
		if source.Kind != "source" {
			continue
		}
		labels := append([]string(nil), source.Labels...)
		sort.Strings(labels)
		for _, category := range labels {
			if stopped {
				break
			}
			prev := map[string]string{origin: ""}
			queue := []string{origin}
			for head := 0; head < len(queue); head++ {
				if !consume() {
					stopped = true
					break
				}
				id := queue[head]
				node := nodes[id]
				if node.Kind == "sanitize" && contains(node.Cleans, category) {
					continue
				}
				if node.Kind == "sink" && (len(node.Accepts) == 0 || contains(node.Accepts, category)) {
					path := []string{}
					for current := id; current != ""; current = prev[current] {
						path = append(path, current)
					}
					for i, j := 0, len(path)-1; i < j; i, j = i+1, j-1 {
						path[i], path[j] = path[j], path[i]
					}
					r.Findings = append(r.Findings, Finding{Source: origin, Category: category, Sink: id, Path: path})
				}
				for _, next := range adj[id] {
					if !consume() {
						stopped = true
						break
					}
					if _, seen := prev[next]; !seen {
						prev[next] = id
						queue = append(queue, next)
					}
				}
				if stopped {
					break
				}
			}
		}
	}
	for reason := range reasons {
		r.Reasons = append(r.Reasons, reason)
	}
	sort.Strings(r.Reasons)
	if len(r.Reasons) > 0 {
		r.Coverage = "INCOMPLETE"
	}
	sort.Slice(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		if a.Category != b.Category {
			return a.Category < b.Category
		}
		return a.Sink < b.Sink
	})
	return r, nil
}
