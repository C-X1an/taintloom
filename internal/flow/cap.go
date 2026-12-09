package flow

import (
	"encoding/json"
	"errors"
	"sort"
)

// ErrOutputBudgetTooSmall is returned when maxBytes is smaller than the minimal valid JSON envelope.
var ErrOutputBudgetTooSmall = errors.New("max-output-bytes is smaller than minimal valid report envelope")

// MaxOutputBytes is the deterministic hard output ceiling (16 MiB, AC-027).
const MaxOutputBytes = 16 << 20

// CapJSON serializes r as canonical JSON with a trailing newline, enforcing
// maxBytes deterministically. If serialization would exceed maxBytes, findings
// are trimmed deterministically from the end, coverage becomes INCOMPLETE, and
// "output_budget" is recorded in reasons.
func CapJSON(r Result, maxBytes int) ([]byte, Result, error) {
	if maxBytes <= 0 {
		maxBytes = MaxOutputBytes
	}
	if r.Reasons == nil {
		r.Reasons = []string{}
	}
	if r.Findings == nil {
		r.Findings = []Finding{}
	}
	b, err := marshalLine(r)
	if err != nil {
		return nil, r, err
	}
	if len(b) <= maxBytes {
		return b, r, nil
	}

	// Mark incomplete with output_budget before binary-searching finding count.
	r.Coverage = "INCOMPLETE"
	if !contains(r.Reasons, "output_budget") {
		r.Reasons = append(append([]string(nil), r.Reasons...), "output_budget")
		sort.Strings(r.Reasons)
	}
	allFindings := r.Findings
	lo, hi := 0, len(allFindings)
	bestIdx := 0
	var bestBytes []byte
	for lo <= hi {
		mid := lo + (hi-lo)/2
		cand := r
		if mid == 0 {
			cand.Findings = []Finding{}
		} else {
			cand.Findings = allFindings[:mid]
		}
		cb, err := marshalLine(cand)
		if err != nil {
			return nil, r, err
		}
		if len(cb) <= maxBytes {
			bestIdx = mid
			bestBytes = cb
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	if bestBytes != nil {
		if bestIdx == 0 {
			r.Findings = []Finding{}
		} else {
			r.Findings = allFindings[:bestIdx]
		}
		return bestBytes, r, nil
	}
	// Even with 0 findings, reasons list itself exceeded maxBytes (e.g. many unknown:<node>).
	// Preserve "output_budget" and as many sorted reasons as fit within maxBytes.
	r.Findings = []Finding{}
	origReasons := r.Reasons
	lo, hi = 1, len(origReasons)
	bestBytes = nil
	bestReasons := []string{"output_budget"}
	for lo <= hi {
		mid := lo + (hi-lo)/2
		rs := make([]string, 0, mid+1)
		hasBudget := false
		for i := 0; i < mid && i < len(origReasons); i++ {
			if origReasons[i] == "output_budget" {
				hasBudget = true
			}
			rs = append(rs, origReasons[i])
		}
		if !hasBudget {
			rs = append(rs, "output_budget")
			sort.Strings(rs)
		}
		cand := r
		cand.Reasons = rs
		cb, err := marshalLine(cand)
		if err != nil {
			return nil, r, err
		}
		if len(cb) <= maxBytes {
			bestBytes = cb
			bestReasons = rs
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	if bestBytes != nil {
		r.Reasons = bestReasons
		return bestBytes, r, nil
	}
	r.Reasons = []string{"output_budget"}
	b, err = marshalLine(r)
	if err != nil {
		return nil, r, err
	}
	if len(b) > maxBytes {
		return nil, r, ErrOutputBudgetTooSmall
	}
	return b, r, nil
}

func marshalLine(r Result) ([]byte, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
