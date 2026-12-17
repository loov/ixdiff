package fndiff

import (
	"fmt"
	"maps"
	"testing"

	"github.com/loov/disasm/objfile"
)

func TestCanonicalName_StripsRenumberedParts(t *testing.T) {
	tests := []struct {
		name, want string
	}{
		// Names as emitted by the compiler (go tool nm).
		{"main.f.func1", "main.f.func"},
		{"main.f.func2", "main.f.func"},
		{"main.G.func1.1", "main.G.func."},
		{"main.G.func1.2", "main.G.func."},
		{"main.G-range1", "main.G-range"},
		{"main.main.gowrap12", "main.main.gowrap"},
		{"main.main.deferwrap1", "main.main.deferwrap"},
		{"slices.Sort[go.shape.int]", "slices.Sort"},
		{"main.(*S[go.shape.int]).Has", "main.(*S).Has"},
		{"main.(*S[go.shape.int]).Has.func1", "main.(*S).Has.func"},
		{"main.F[go.shape.[]int].func1", "main.F.func"},
		{"main.F[go.shape.map[string][]int]", "main.F"},
		{"example.com/go1.21/x.f", "example.com/go1.21/x.f"},
		{"main.plain", "main.plain"},
	}
	for _, tt := range tests {
		if got := canonicalName(tt.name); got != tt.want {
			t.Errorf("canonicalName(%q) = %q, want %q", tt.name, got, tt.want)
		}
	}
}

// mk returns a single-sided pair for MatchRenames tests.
func mk(name string, state State) *Pair {
	p := &Pair{Name: name, State: state}
	fn := &objfile.Func{Name: name}
	switch state {
	case StateAdded:
		p.New = fn
	case StateRemoved:
		p.Old = fn
	}
	return p
}

// renames returns the new name -> old name of every renamed pair.
func renames(pairs []*Pair) map[string]string {
	got := map[string]string{}
	for _, p := range pairs {
		if p.RenamedFrom != "" {
			got[p.Name] = p.RenamedFrom
		}
	}
	return got
}

func TestMatchRenames_PairsByCanonicalNameAndSimilarity(t *testing.T) {
	pairs := []*Pair{
		mk("main.f.func2", StateAdded), // canonical match with .func1
		mk("main.f.func1", StateRemoved),
		mk("main.newName", StateAdded), // similarity match
		mk("main.oldName", StateRemoved),
		mk("main.reallyGone", StateRemoved), // stays removed
		{Name: "main.same", State: StateIdentical},
	}
	similar := func(old, new *objfile.Func) int {
		if old.Name == "main.oldName" && new.Name == "main.newName" {
			return 1000
		}
		return 0
	}

	got := MatchRenames(pairs, similar)

	byName := map[string]*Pair{}
	for _, p := range got {
		byName[p.Name] = p
	}
	if p := byName["main.f.func2"]; p == nil || p.State != StateChanged || p.RenamedFrom != "main.f.func1" {
		t.Errorf("closure renumbering not paired: %+v", p)
	}
	if p := byName["main.newName"]; p == nil || p.State != StateChanged || p.RenamedFrom != "main.oldName" {
		t.Errorf("similarity rename not paired: %+v", p)
	}
	if p := byName["main.reallyGone"]; p == nil || p.State != StateRemoved {
		t.Errorf("unmatched removal should stay removed: %+v", p)
	}
	if _, ok := byName["main.f.func1"]; ok {
		t.Error("removed side of a rename still present")
	}
	if len(got) != 4 {
		t.Errorf("got %d pairs, want 4: %+v", len(got), got)
	}
}

func TestMatchRenames_PrefersBestScore(t *testing.T) {
	// a and b are near-identical; a2 equals a and b2 equals b. Taking
	// the first acceptable candidate would cross them.
	pairs := []*Pair{
		mk("main.b2", StateAdded),
		mk("main.a2", StateAdded),
		mk("main.a", StateRemoved),
		mk("main.b", StateRemoved),
	}
	similar := func(old, new *objfile.Func) int {
		if old.Name[len("main."):] == new.Name[len("main."):len(new.Name)-1] {
			return 1000
		}
		return 950
	}

	got := renames(MatchRenames(pairs, similar))
	want := map[string]string{"main.a2": "main.a", "main.b2": "main.b"}
	if !maps.Equal(got, want) {
		t.Errorf("renames = %v, want %v", got, want)
	}
}

func TestMatchRenames_OnlyWithinPackage(t *testing.T) {
	pairs := []*Pair{
		mk("p.x", StateRemoved),
		mk("q.y", StateAdded),
	}
	similar := func(old, new *objfile.Func) int { return 1000 }

	if got := renames(MatchRenames(pairs, similar)); len(got) != 0 {
		t.Errorf("renames across packages: %v", got)
	}
}

func TestMatchRenames_CapsCandidatesPerPackage(t *testing.T) {
	// A package with too many candidates to score must not disable
	// similarity matching in other packages.
	var pairs []*Pair
	for i := range 250 {
		pairs = append(pairs,
			mk(fmt.Sprintf("big.removed%d", i), StateRemoved),
			mk(fmt.Sprintf("big.added%d", i), StateAdded))
	}
	pairs = append(pairs, mk("main.old", StateRemoved), mk("main.new", StateAdded))
	similar := func(old, new *objfile.Func) int {
		if old.Name == "main.old" && new.Name == "main.new" {
			return 1000
		}
		return 0
	}

	got := renames(MatchRenames(pairs, similar))
	want := map[string]string{"main.new": "main.old"}
	if !maps.Equal(got, want) {
		t.Errorf("renames = %v, want %v", got, want)
	}
}
