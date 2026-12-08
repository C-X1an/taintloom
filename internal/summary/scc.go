package summary

import "sort"

// TarjanSCC computes strongly connected components of a directed graph in
// reverse topological order (callees/leaves first, callers after), with
// deterministic sorted traversal and sorted members within each SCC.
func TarjanSCC(nodes []string, adj map[string][]string) [][]string {
	sortedNodes := append([]string(nil), nodes...)
	sort.Strings(sortedNodes)
	nodeSet := make(map[string]bool, len(sortedNodes))
	for _, n := range sortedNodes {
		nodeSet[n] = true
	}

	index := 0
	indices := make(map[string]int, len(sortedNodes))
	lowlink := make(map[string]int, len(sortedNodes))
	onStack := make(map[string]bool, len(sortedNodes))
	var stack []string
	var sccs [][]string

	var strongConnect func(v string)
	strongConnect = func(v string) {
		index++
		indices[v] = index
		lowlink[v] = index
		stack = append(stack, v)
		onStack[v] = true

		neighbors := append([]string(nil), adj[v]...)
		sort.Strings(neighbors)
		for _, w := range neighbors {
			if !nodeSet[w] {
				continue
			}
			if indices[w] == 0 {
				strongConnect(w)
				if lowlink[w] < lowlink[v] {
					lowlink[v] = lowlink[w]
				}
			} else if onStack[w] {
				if indices[w] < lowlink[v] {
					lowlink[v] = indices[w]
				}
			}
		}

		if lowlink[v] == indices[v] {
			var comp []string
			for {
				w := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				onStack[w] = false
				comp = append(comp, w)
				if w == v {
					break
				}
			}
			sort.Strings(comp)
			sccs = append(sccs, comp)
		}
	}

	for _, v := range sortedNodes {
		if indices[v] == 0 {
			strongConnect(v)
		}
	}
	// Tarjan emits sinks/callees first in DFS postorder — exactly reverse topological order!
	return sccs
}
