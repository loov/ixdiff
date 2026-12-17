package ixdiff

import (
	"fmt"
	"testing"

	"github.com/loov/ixdiff/internal/norm"
	"github.com/loov/ixdiff/internal/testbin"
)

func TestSimilarity_ScoresNearIdenticalBodies(t *testing.T) {
	lines := func(n int, edit ...int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("MOVQ $%d, AX", i)
		}
		for _, i := range edit {
			out[i] = "NOP"
		}
		return out
	}
	tests := []struct {
		name string
		a, b []string
		want int
	}{
		{"equal", lines(20), lines(20), 1000},
		{"one of twenty changed", lines(20), lines(20, 3), 950},
		{"one added", lines(20), lines(21), 952},
		{"below threshold", lines(10), lines(10, 1, 2), 0},
		{"both empty", []string{}, []string{}, 0},
		{"one empty", nil, lines(1), 0},
	}
	for _, tt := range tests {
		if got := similarity(tt.a, tt.b); got != tt.want {
			t.Errorf("%s: similarity = %d, want %d", tt.name, got, tt.want)
		}
	}
}

func TestCommonLines_CountsMultisetIntersection(t *testing.T) {
	a := []string{"x", "x", "y", "z"}
	b := []string{"x", "y", "y", "w"}
	if got := commonLines(a, b); got != 2 {
		t.Errorf("commonLines = %d, want 2", got)
	}
}

func TestBodySimilar_MatchesRenamedBody(t *testing.T) {
	open := func(tags string) *Binary {
		bin, err := Open(testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64", Tags: tags}))
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		t.Cleanup(func() { _ = bin.Close() })
		return bin
	}
	old, new := open("pad"), open("rename")
	score := bodySimilar(old, new, norm.Options{Arch: old.Arch()})

	pad := old.obj.Func("main.aaaPad")
	renamed := new.obj.Func("main.aaaRenamed")
	if pad == nil || renamed == nil {
		t.Fatalf("fixture functions missing: %v, %v", pad, renamed)
	}
	if got := score(pad, renamed); got < 900 {
		t.Errorf("score(aaaPad, aaaRenamed) = %d, want >= 900", got)
	}
	if got := score(pad, new.obj.Func("main.main")); got != 0 {
		t.Errorf("score(aaaPad, main) = %d, want 0", got)
	}
}
