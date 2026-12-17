package ixdiff_test

import (
	"testing"

	"github.com/loov/ixdiff/internal/testbin"
	"github.com/loov/ixdiff/ixdiff"
)

func TestCompare_MatchesRenamedFunction(t *testing.T) {
	renamed := testbin.Config{GOOS: "linux", GOARCH: "amd64", Tags: "rename"}
	d := compare(t, padded, renamed)

	var found bool
	for _, p := range d.Pairs() {
		switch p.Name {
		case "main.aaaRenamed":
			found = true
			if p.State != ixdiff.Changed && p.State != ixdiff.RelocationOnly {
				t.Errorf("State = %v, want changed or relocation-only", p.State)
			}
			if p.RenamedFrom != "main.aaaPad" {
				t.Errorf("RenamedFrom = %q, want main.aaaPad", p.RenamedFrom)
			}
			if p.Old == nil || p.New == nil {
				t.Errorf("Old = %v, New = %v, want both set", p.Old, p.New)
			}
		case "main.aaaPad":
			t.Errorf("main.aaaPad still reported on its own as %v", p.State)
		}
	}
	if !found {
		t.Error("main.aaaRenamed not reported")
	}
}
