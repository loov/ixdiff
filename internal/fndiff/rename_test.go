package fndiff

import (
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

func TestMatchRenames_PairsByCanonicalNameAndSimilarity(t *testing.T) {
	mk := func(name string, state State) *Pair {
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
	pairs := []*Pair{
		mk("main.f.func2", StateAdded), // canonical match with .func1
		mk("main.f.func1", StateRemoved),
		mk("main.newName", StateAdded), // similarity match
		mk("main.oldName", StateRemoved),
		mk("main.reallyGone", StateRemoved), // stays removed
		{Name: "main.same", State: StateIdentical},
	}
	similar := func(old, new *objfile.Func) bool {
		return old.Name == "main.oldName" && new.Name == "main.newName"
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
