package report

import (
	"encoding/json"
	"fmt"
	"sort"
)

const SarifSchemaURI = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"

// SARIF v2.1.0 minimal strict structures (OASIS SARIF 2.1.0).
type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations"`
	Results     []sarifResult     `json:"results"`
	Properties  map[string]any    `json:"properties"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string       `json:"id"`
	Name             string       `json:"name"`
	ShortDescription sarifMessage `json:"shortDescription"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifInvocation struct {
	ExecutionSuccessful        bool                `json:"executionSuccessful"`
	ToolExecutionNotifications []sarifNotification `json:"toolExecutionNotifications"`
}

type sarifNotification struct {
	Descriptor *sarifDescriptor `json:"descriptor,omitempty"`
	Level      string           `json:"level"`
	Message    sarifMessage     `json:"message"`
	Locations  []sarifLocation  `json:"locations,omitempty"`
}

type sarifDescriptor struct {
	ID string `json:"id"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	RelatedLocations    []sarifLocation   `json:"relatedLocations,omitempty"`
	CodeFlows           []sarifCodeFlow   `json:"codeFlows,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
}

type sarifLocation struct {
	ID               int                    `json:"id,omitempty"`
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation,omitempty"`
	Message          *sarifMessage          `json:"message,omitempty"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine,omitempty"`
	StartColumn int `json:"startColumn,omitempty"`
	ByteOffset  int `json:"byteOffset,omitempty"`
}

type sarifCodeFlow struct {
	ThreadFlows []sarifThreadFlow `json:"threadFlows"`
}

type sarifThreadFlow struct {
	Locations []sarifThreadFlowLocation `json:"locations"`
}

type sarifThreadFlowLocation struct {
	Location sarifLocation `json:"location"`
}

// RenderSARIF renders rep as an OASIS SARIF v2.1.0 document, enforcing maxBytes (AC-018, AC-027).
func RenderSARIF(rep SourceReport, maxBytes int) ([]byte, SourceReport, error) {
	return renderCapped(rep, maxBytes, func(r SourceReport) ([]byte, error) {
		doc := buildSARIF(r)
		b, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(b, '\n'), nil
	})
}

func buildSARIF(rep SourceReport) sarifLog {
	ruleSet := map[string]sarifRule{}
	for _, f := range rep.Findings {
		if _, exists := ruleSet[f.RuleID]; !exists {
			ruleSet[f.RuleID] = sarifRule{
				ID:   f.RuleID,
				Name: "TaintFlow_" + f.Category,
				ShortDescription: sarifMessage{
					Text: fmt.Sprintf("Possible %s information flow from modelled source to sink", f.Category),
				},
			}
		}
	}
	ruleIDs := make([]string, 0, len(ruleSet))
	for id := range ruleSet {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)
	rules := make([]sarifRule, 0, len(ruleIDs))
	for _, id := range ruleIDs {
		rules = append(rules, ruleSet[id])
	}

	results := make([]sarifResult, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		sinkLoc := sarifLocation{
			PhysicalLocation: makePhysLoc(f.Sink.File, f.Sink.Line, f.Sink.Col, f.Sink.ByteOffset),
			Message:          &sarifMessage{Text: "Sink: " + f.Sink.Symbol},
		}
		srcLoc := sarifLocation{
			ID:               1,
			PhysicalLocation: makePhysLoc(f.Source.File, f.Source.Line, f.Source.Col, f.Source.ByteOffset),
			Message:          &sarifMessage{Text: "Source (" + f.Category + "): " + f.Source.Symbol},
		}
		tfl := make([]sarifThreadFlowLocation, 0, len(f.Witness))
		for idx, st := range f.Witness {
			tfl = append(tfl, sarifThreadFlowLocation{
				Location: sarifLocation{
					PhysicalLocation: makePhysLoc(st.File, st.Line, st.Col, st.ByteOffset),
					Message:          &sarifMessage{Text: fmt.Sprintf("Step %d [%s] in %s: %s", idx+1, st.Kind, st.Function, st.Detail)},
				},
			})
		}
		var codeFlows []sarifCodeFlow
		if len(tfl) > 0 {
			codeFlows = []sarifCodeFlow{{ThreadFlows: []sarifThreadFlow{{Locations: tfl}}}}
		}
		results = append(results, sarifResult{
			RuleID: f.RuleID,
			Level:  "warning",
			Message: sarifMessage{
				Text: fmt.Sprintf("Possible %s flow from %s to %s (abstract witness; not a confirmed exploit)", f.Category, f.Source.Symbol, f.Sink.Symbol),
			},
			Locations:        []sarifLocation{sinkLoc},
			RelatedLocations: []sarifLocation{srcLoc},
			CodeFlows:        codeFlows,
			PartialFingerprints: map[string]string{
				"taintloom/v1": f.ID,
			},
		})
	}

	// Coverage visibility in toolExecutionNotifications (API_SPEC.md / AC-018).
	notifications := make([]sarifNotification, 0, len(rep.Diagnostics)+1)
	if rep.Coverage == "INCOMPLETE" {
		notifications = append(notifications, sarifNotification{
			Descriptor: &sarifDescriptor{ID: "taintloom/incomplete"},
			Level:      "warning",
			Message:    sarifMessage{Text: rep.Disclaimer},
		})
	}
	for _, d := range rep.Diagnostics {
		n := sarifNotification{
			Descriptor: &sarifDescriptor{ID: d.Code},
			Level:      "warning",
			Message:    sarifMessage{Text: d.Message},
		}
		if d.File != "" {
			n.Locations = []sarifLocation{{
				PhysicalLocation: makePhysLoc(d.File, d.Line, d.Col, 0),
			}}
		}
		notifications = append(notifications, n)
	}

	return sarifLog{
		Schema:  SarifSchemaURI,
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:           "TaintLoom",
					Version:        rep.AnalyzerVersion,
					InformationURI: "https://github.com/C-X1an/taintloom",
					Rules:          rules,
				},
			},
			Invocations: []sarifInvocation{{
				ExecutionSuccessful:        true,
				ToolExecutionNotifications: notifications,
			}},
			Results: results,
			Properties: map[string]any{
				"coverage":        rep.Coverage,
				"disclaimer":      rep.Disclaimer,
				"reasons":         rep.Reasons,
				"module_path":     rep.ModulePath,
				"snapshot_sha256": rep.SnapshotSHA256,
				"policy_sha256":   rep.PolicySHA256,
				"env_identity":    rep.EnvIdentity,
				"toolchain":       rep.Toolchain,
			},
		}},
	}
}

func makePhysLoc(file string, line, col, byteOffset int) *sarifPhysicalLocation {
	pl := &sarifPhysicalLocation{
		ArtifactLocation: sarifArtifactLocation{URI: SafeRelativeURI(file)},
	}
	if line > 0 {
		reg := &sarifRegion{StartLine: line}
		if col > 0 {
			reg.StartColumn = col
		}
		if byteOffset > 0 {
			reg.ByteOffset = byteOffset
		}
		pl.Region = reg
	}
	return pl
}
