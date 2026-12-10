package policy

import (
	"strings"
	"testing"
)

func TestDecodeAndExactMatch(t *testing.T) {
	raw := `{
  "version": 1,
  "models": [
    {"symbol":"example.org/demo/input.Read","kind":"source","results":[0],"categories":["untrusted"]},
    {"symbol":"example.org/demo/exec.Run","kind":"sink","args":[0],"categories":["untrusted"]},
    {"symbol":"example.org/demo/path.Clean","kind":"sanitizer","args":[0],"results":[0],"categories":["path"],"precondition":"trusted_model"},
    {"symbol":"example.org/demo/db.(*Conn).Query","kind":"sink","args":[-1,0],"categories":["untrusted"]}
  ]
}`
	p, err := Decode(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("unexpected decode error: %v", err)
	}
	if p.SHA256() == "" {
		t.Fatal("missing policy digest")
	}
	// Exact match works.
	if got := p.Match("example.org/demo/path.Clean"); len(got) != 1 || got[0].Kind != "sanitizer" {
		t.Fatalf("exact match failed: %+v", got)
	}
	// Receiver form normalization matches both notations identically.
	if got := p.Match("(*example.org/demo/db.Conn).Query"); len(got) != 1 || got[0].Kind != "sink" {
		t.Fatalf("canonical method match failed: %+v", got)
	}
	// AC-017: unrelated package with identical function basename MUST NOT match.
	for _, unrelated := range []string{
		"example.org/other/path.Clean",
		"example.org/demo/other.Clean",
		"path.Clean",
		"Clean",
		"(*example.org/other/db.Conn).Query",
	} {
		if got := p.Match(unrelated); len(got) != 0 {
			t.Fatalf("basename/unrelated symbol %q matched unexpectedly: %+v", unrelated, got)
		}
	}
}

func TestRejectMalformedPolicies(t *testing.T) {
	bad := []string{
		`{"version":2,"models":[]}`,
		`{"version":1,"version":1,"models":[]}`,
		`{"version":1,"Version":1,"models":[]}`,
		`{"version":1,"extra":1,"models":[]}`,
		`{"version":1,"models":null}`,
		`{"version":1,"models":[{"symbol":"Clean","kind":"sanitizer","args":[0],"results":[0],"categories":["path"]}]}`,
		`{"version":1,"models":[{"symbol":"example.org/p.*","kind":"sanitizer","args":[0],"results":[0],"categories":["path"]}]}`,
		`{"version":1,"models":[{"symbol":"example.org/p.F","kind":"sanitizer","args":[0],"results":[-1],"categories":["path"]}]}`,
		`{"version":1,"models":[{"symbol":"example.org/p.F","kind":"bogus","args":[0]}]}`,
		// AUD-06: invalid method names in receiver syntax and null elements inside arrays
		`{"version":1,"models":[{"symbol":"(*example.org/p.Type).<script>","kind":"sink","args":[0]}]}`,
		`{"version":1,"models":[{"symbol":"(*example.org/p.Type).*","kind":"sink","args":[0]}]}`,
		`{"version":1,"models":[{"symbol":"(example.org/p.Type).Bad!Name","kind":"sink","args":[0]}]}`,
		`{"version":1,"models":[{"symbol":"example.org/p.F","kind":"sink","args":[null]}]}`,
		`{"version":1,"models":[{"symbol":"example.org/p.F","kind":"source","results":[null],"categories":["untrusted"]}]}`,
		`{"version":1,"models":[{"symbol":"example.org/p.F","kind":"source","results":[0],"categories":[null]}]}`,
		`{"version":1,"models":[null]}`,
	}
	for _, s := range bad {
		if _, err := Decode(strings.NewReader(s)); err == nil {
			t.Fatalf("accepted invalid policy: %s", s)
		}
	}
}

func TestValidateSignature(t *testing.T) {
	m := Model{Symbol: "example.org/p.Clean", Kind: "sanitizer", Args: []int{0}, Results: []int{0}, Categories: []string{"path"}}
	if err := ValidateSignature(m, false, 1, 1, false); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	if err := ValidateSignature(m, false, 0, 1, false); err == nil {
		t.Fatal("arg out-of-range accepted")
	}
	if err := ValidateSignature(m, false, 1, 0, false); err == nil {
		t.Fatal("result out-of-range accepted")
	}
	mRecv := Model{Symbol: "(*example.org/p.T).Clean", Kind: "sanitizer", Args: []int{-1}, Results: []int{0}, Categories: []string{"path"}}
	if err := ValidateSignature(mRecv, false, 1, 1, false); err == nil {
		t.Fatal("receiver slot accepted on non-method")
	}
	if err := ValidateSignature(mRecv, true, 1, 1, false); err != nil {
		t.Fatalf("valid method receiver rejected: %v", err)
	}
}
