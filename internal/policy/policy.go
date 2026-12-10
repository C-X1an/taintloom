// Package policy parses, validates, and matches operator-owned exact symbol
// taint models (FR-009, AC-017). Matching is strictly by fully qualified
// canonical symbol name; basename matching is forbidden.
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"unicode/utf8"
)

const (
	MaxPolicyBytes = 4 << 20
	MaxModels      = 4096
	MaxDepth       = 64
)

var (
	categoryPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	// Wildcards and bare basenames without package qualification are rejected.
	// Pointer receiver '*' is validated structurally inside CanonicalSymbol.
	forbiddenSymbolChars = "? \t\r\n"
)

// Model defines taint behavior for one exact fully qualified Go symbol.
type Model struct {
	Symbol       string   `json:"symbol"`
	Kind         string   `json:"kind"` // source | sink | sanitizer | propagator
	Args         []int    `json:"args,omitempty"`
	Results      []int    `json:"results,omitempty"`
	Categories   []string `json:"categories,omitempty"`
	Precondition string   `json:"precondition,omitempty"`
}

// Policy is an operator-authorized, validated set of symbol taint models.
type Policy struct {
	Version int     `json:"version"`
	Models  []Model `json:"models"`

	sha256     string
	bySymbol   map[string][]Model
	categories []string
}

// DecodeFile reads and strictly validates a policy JSON file from path.
func DecodeFile(path string) (Policy, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return Policy{}, errors.New("policy must be a regular non-symlink file")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return Policy{}, errors.New("cannot open policy file")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return Policy{}, errors.New("policy must be a regular file")
	}
	return Decode(f)
}

// Decode strictly validates untrusted/operator policy JSON (bounded, valid UTF-8,
// no duplicate keys, exact case keys, no unknown fields, valid symbol format).
func Decode(r io.Reader) (Policy, error) {
	var p Policy
	b, err := io.ReadAll(io.LimitReader(r, MaxPolicyBytes+1))
	if err != nil {
		return p, errors.New("cannot read policy")
	}
	if len(b) > MaxPolicyBytes {
		return p, errors.New("policy exceeds byte limit")
	}
	if !utf8.Valid(b) {
		return p, errors.New("policy is not valid UTF-8")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err = uniqueValue(d, 0); err != nil {
		return p, err
	}
	if _, err = d.Token(); err != io.EOF {
		return p, errors.New("trailing JSON value in policy")
	}
	if err = exactKeys(b); err != nil {
		return p, err
	}
	d = json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err = d.Decode(&p); err != nil {
		return Policy{}, errors.New("invalid policy JSON fields or types")
	}
	if err = p.validateAndIndex(); err != nil {
		return Policy{}, err
	}
	sum := sha256.Sum256(b)
	p.sha256 = hex.EncodeToString(sum[:])
	return p, nil
}

// SHA256 returns the hex SHA256 digest of the decoded policy bytes.
func (p Policy) SHA256() string {
	return p.sha256
}

// Categories returns the sorted unique union of categories declared in p.
func (p Policy) Categories() []string {
	return append([]string(nil), p.categories...)
}

// Match returns all models matching the exact canonical symbol. Never matches by basename.
func (p Policy) Match(symbol string) []Model {
	canon, err := CanonicalSymbol(symbol)
	if err != nil {
		return nil
	}
	ms := p.bySymbol[canon]
	if len(ms) == 0 {
		return nil
	}
	return append([]Model(nil), ms...)
}

// CanonicalSymbol normalizes Go method/function syntax into one unambiguous
// fully qualified form while strictly rejecting bare basenames and wildcards.
//
// Supported exact forms:
//   - "example.org/pkg.Func" -> "example.org/pkg.Func"
//   - "net/http.Get" -> "net/http.Get"
//   - "os/exec.Command" -> "os/exec.Command"
//   - "(*example.org/pkg.Type).Method" -> "(*example.org/pkg.Type).Method"
//   - "example.org/pkg.(*Type).Method" -> "(*example.org/pkg.Type).Method"
//   - "(example.org/pkg.Type).Method" -> "(example.org/pkg.Type).Method"
//   - "example.org/pkg.(Type).Method" -> "(example.org/pkg.Type).Method"
//   - "fmt.Sprintf" -> "fmt.Sprintf"
func CanonicalSymbol(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 512 || strings.ContainsAny(s, forbiddenSymbolChars) {
		return "", errors.New("invalid symbol format")
	}
	// Form: (*pkg.Type).Method or (pkg.Type).Method (ssa.Function.String() style)
	if strings.HasPrefix(s, "(") {
		closeIdx := strings.Index(s, ").")
		if closeIdx <= 1 || closeIdx+2 >= len(s) {
			return "", errors.New("malformed method receiver symbol")
		}
		recv := s[1:closeIdx]
		method := s[closeIdx+2:]
		if !validIdent(method) {
			return "", errors.New("invalid method name")
		}
		ptr := ""
		if strings.HasPrefix(recv, "*") {
			ptr = "*"
			recv = recv[1:]
		}
		dot := strings.LastIndex(recv, ".")
		if dot <= 0 || dot == len(recv)-1 {
			return "", errors.New("receiver must be package-qualified")
		}
		pkg := recv[:dot]
		typ := recv[dot+1:]
		if !validPkgPath(pkg) || !validIdent(typ) {
			return "", errors.New("invalid receiver package or type")
		}
		return fmt.Sprintf("(%s%s.%s).%s", ptr, pkg, typ, method), nil
	}

	// Form: pkg.(*Type).Method or pkg.(Type).Method
	if parenIdx := strings.Index(s, ".("); parenIdx > 0 {
		pkg := s[:parenIdx]
		rest := s[parenIdx+2:]
		closeIdx := strings.Index(rest, ").")
		if closeIdx <= 0 || closeIdx+2 >= len(rest) {
			return "", errors.New("malformed method symbol")
		}
		recv := rest[:closeIdx]
		method := rest[closeIdx+2:]
		ptr := ""
		if strings.HasPrefix(recv, "*") {
			ptr = "*"
			recv = recv[1:]
		}
		if !validPkgPath(pkg) || !validIdent(recv) || !validIdent(method) {
			return "", errors.New("invalid package, receiver type, or method")
		}
		return fmt.Sprintf("(%s%s.%s).%s", ptr, pkg, recv, method), nil
	}

	// Form: pkg.Func (must contain at least one dot separating package path from func name)
	dot := strings.LastIndex(s, ".")
	if dot <= 0 || dot == len(s)-1 {
		return "", errors.New("symbol must be fully qualified as pkg.Name")
	}
	pkg := s[:dot]
	name := s[dot+1:]
	if !validPkgPath(pkg) || !validIdent(name) {
		return "", errors.New("invalid package path or function name")
	}
	return pkg + "." + name, nil
}

func validPkgPath(pkg string) bool {
	if pkg == "" || strings.HasPrefix(pkg, "/") || strings.HasSuffix(pkg, "/") || strings.Contains(pkg, "..") {
		return false
	}
	for _, r := range pkg {
		if r <= 0x20 || r >= 0x7f || strings.ContainsRune("*?()[]{}\"'\\`", r) {
			return false
		}
	}
	return true
}

func validIdent(name string) bool {
	if name == "" {
		return false
	}
	for i, r := range name {
		ok := (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '_' || (i > 0 && (r >= '0' && r <= '9' || r == '$'))
		if !ok {
			return false
		}
	}
	return true
}

// ValidateSignature verifies model arg/result slot indices against an actual
// loaded Go function signature. A mismatch must mark analysis INCOMPLETE and
// must NOT apply sanitization (API_SPEC.md).
func ValidateSignature(m Model, hasReceiver bool, paramCount, resultCount int, variadic bool) error {
	for _, idx := range m.Args {
		if idx == -1 {
			if !hasReceiver {
				return fmt.Errorf("model %s references receiver (-1) on non-method", m.Symbol)
			}
			continue
		}
		if idx < 0 {
			return fmt.Errorf("model %s has invalid negative arg %d", m.Symbol, idx)
		}
		if variadic {
			// Variadic accepts any index >= 0; last formal parameter captures variadic args.
			if paramCount == 0 {
				return fmt.Errorf("model %s arg %d out of range", m.Symbol, idx)
			}
			continue
		}
		if idx >= paramCount {
			return fmt.Errorf("model %s arg %d out of range [0,%d)", m.Symbol, idx, paramCount)
		}
	}
	for _, idx := range m.Results {
		if idx < 0 || idx >= resultCount {
			return fmt.Errorf("model %s result %d out of range [0,%d)", m.Symbol, idx, resultCount)
		}
	}
	return nil
}

func (p *Policy) validateAndIndex() error {
	if p.Version != 1 {
		return errors.New("unsupported policy version")
	}
	if len(p.Models) > MaxModels {
		return errors.New("policy exceeds model limit")
	}
	p.bySymbol = make(map[string][]Model, len(p.Models))
	catSet := map[string]bool{}
	for i := range p.Models {
		m := p.Models[i]
		canon, err := CanonicalSymbol(m.Symbol)
		if err != nil {
			return fmt.Errorf("model[%d]: %w", i, err)
		}
		m.Symbol = canon
		if len(m.Categories) > 32 {
			return fmt.Errorf("model[%d]: too many categories", i)
		}
		seenCat := map[string]bool{}
		for _, c := range m.Categories {
			if !categoryPattern.MatchString(c) || seenCat[c] {
				return fmt.Errorf("model[%d]: invalid or duplicate category %q", i, c)
			}
			seenCat[c] = true
			catSet[c] = true
		}
		if err := validateSlots(m.Args, true); err != nil {
			return fmt.Errorf("model[%d]: args: %w", i, err)
		}
		if err := validateSlots(m.Results, false); err != nil {
			return fmt.Errorf("model[%d]: results: %w", i, err)
		}
		switch m.Kind {
		case "source":
			if len(m.Categories) == 0 || (len(m.Results) == 0 && len(m.Args) == 0) {
				return fmt.Errorf("model[%d]: source requires categories and at least one result or out-arg slot", i)
			}
		case "sink":
			if len(m.Args) == 0 {
				return fmt.Errorf("model[%d]: sink requires at least one arg slot", i)
			}
		case "sanitizer":
			if len(m.Categories) == 0 || len(m.Args) == 0 || len(m.Results) == 0 {
				return fmt.Errorf("model[%d]: sanitizer requires categories, args, and results", i)
			}
		case "propagator":
			if len(m.Args) == 0 || len(m.Results) == 0 {
				return fmt.Errorf("model[%d]: propagator requires args and results", i)
			}
		default:
			return fmt.Errorf("model[%d]: unknown kind %q", i, m.Kind)
		}
		p.Models[i] = m
		p.bySymbol[canon] = append(p.bySymbol[canon], m)
	}
	p.categories = make([]string, 0, len(catSet))
	for c := range catSet {
		p.categories = append(p.categories, c)
	}
	sort.Strings(p.categories)
	return nil
}

func validateSlots(slots []int, allowReceiver bool) error {
	if len(slots) > 32 {
		return errors.New("too many slots")
	}
	seen := map[int]bool{}
	for _, s := range slots {
		if s < -1 || (!allowReceiver && s < 0) || s > 256 {
			return fmt.Errorf("slot %d out of range", s)
		}
		if seen[s] {
			return fmt.Errorf("duplicate slot %d", s)
		}
		seen[s] = true
	}
	return nil
}

func exactKeys(b []byte) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(b, &top); err != nil || top == nil {
		return errors.New("policy must be an object")
	}
	allowedTop := map[string]bool{"version": true, "models": true}
	for k := range top {
		if !allowedTop[k] {
			return errors.New("unknown policy field")
		}
	}
	rawModels, ok := top["models"]
	if !ok {
		return nil
	}
	if bytes.Equal(bytes.TrimSpace(rawModels), []byte("null")) {
		return errors.New("policy models must not be null")
	}
	var rows []map[string]json.RawMessage
	if err := json.Unmarshal(rawModels, &rows); err != nil {
		return errors.New("invalid policy models array")
	}
	allowedModel := map[string]bool{
		"symbol":       true,
		"kind":         true,
		"args":         true,
		"results":      true,
		"categories":   true,
		"precondition": true,
	}
	for _, row := range rows {
		if row == nil {
			return errors.New("null policy model")
		}
		for k, v := range row {
			if !allowedModel[k] {
				return errors.New("unknown policy model field")
			}
			if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
				return errors.New("null policy model field")
			}
		}
	}
	return nil
}

func uniqueValue(d *json.Decoder, depth int) error {
	if depth > MaxDepth {
		return errors.New("policy JSON exceeds depth limit")
	}
	tok, err := d.Token()
	if err != nil {
		return errors.New("invalid policy JSON")
	}
	if tok == nil {
		return errors.New("null JSON value is not permitted in policy")
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for d.More() {
			k, err := d.Token()
			if err != nil {
				return errors.New("invalid policy object key")
			}
			s, ok := k.(string)
			if !ok || seen[s] {
				return errors.New("duplicate or invalid policy object key")
			}
			seen[s] = true
			if err = uniqueValue(d, depth+1); err != nil {
				return err
			}
		}
		if closeTok, err := d.Token(); err != nil || closeTok != json.Delim('}') {
			return errors.New("invalid policy object close")
		}
	case '[':
		for d.More() {
			if err = uniqueValue(d, depth+1); err != nil {
				return err
			}
		}
		if closeTok, err := d.Token(); err != nil || closeTok != json.Delim(']') {
			return errors.New("invalid policy array close")
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}
	return nil
}
