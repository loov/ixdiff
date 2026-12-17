package main

import (
	"context"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/zeebo/clingy"

	"github.com/loov/ixdiff/internal/testbin"
	"github.com/loov/ixdiff/ixdiff"
)

var update = flag.Bool("update", false, "rewrite golden files")

// parse runs the clingy environment over args and captures the resolved
// command without executing it.
func parse(t *testing.T, args ...string) (*cmdDiff, error) {
	t.Helper()
	var got *cmdDiff
	_, err := clingy.Environment{
		Name: "ixdiff",
		Root: new(cmdDiff),
		Args: args,
		Wrap: func(ctx context.Context, cmd clingy.Command) error {
			got = cmd.(*cmdDiff)
			return nil
		},
		Stdout: new(strings.Builder),
		Stderr: new(strings.Builder),
	}.Run(context.Background(), nil)
	return got, err
}

func ptr(s string) *string { return &s }

func TestCmdDiff_Setup_ResolvesFlagsAndArgs(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want cmdDiff
	}{
		{
			name: "defaults",
			args: []string{"old.bin", "new.bin"},
			want: cmdDiff{top: 100, sortBy: "size", color: "auto", oldArg: ptr("old.bin"), newArg: ptr("new.bin")},
		},
		{
			name: "all flags",
			args: []string{"--fn", "main.main", "--top", "10", "--sort", "insts", "a", "b"},
			want: cmdDiff{fns: []string{"main.main"}, top: 10, sortBy: "insts", color: "auto", oldArg: ptr("a"), newArg: ptr("b")},
		},
		{
			name: "repeated fn",
			args: []string{"--fn", "main.main", "--fn", "main.sum", "a", "b"},
			want: cmdDiff{fns: []string{"main.main", "main.sum"}, top: 100, sortBy: "size", color: "auto", oldArg: ptr("a"), newArg: ptr("b")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parse(t, tt.args...)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if diff := cmp.Diff(&tt.want, got, cmp.AllowUnexported(cmdDiff{}, palette{})); diff != "" {
				t.Errorf("options mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestHelp_MatchesGolden(t *testing.T) {
	var stdout strings.Builder
	_, err := clingy.Environment{
		Name:   "ixdiff",
		Root:   new(cmdDiff),
		Args:   []string{"-h"},
		Stdout: &stdout,
		Stderr: new(strings.Builder),
	}.Run(context.Background(), nil)
	if err != nil {
		t.Fatalf("run -h: %v", err)
	}

	golden := filepath.Join("testdata", "help.golden")
	if *update {
		if err := os.WriteFile(golden, []byte(stdout.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(string(want), stdout.String()); diff != "" {
		t.Errorf("help output drifted from %s (-want +got);\nupdate README.md and rerun with -update:\n%s", golden, diff)
	}
}

func TestCmdDiff_Execute_RejectsUnknownSortOrder(t *testing.T) {
	got, err := parse(t, "--sort", "bogus", "a", "b")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := got.Execute(context.Background()); err == nil {
		t.Error("expected error for --sort bogus, got nil")
	}
}

func TestCmdDiff_Execute_RejectsNegativeTop(t *testing.T) {
	got, err := parse(t, "--top", "-1", "a", "b")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	err = got.Execute(context.Background())
	if err == nil || !strings.Contains(err.Error(), "--top") {
		t.Errorf("Execute with --top -1 = %v, want a --top error", err)
	}
}

func TestCmdDiff_Execute_SingleBinaryRejectsComparisonFlags(t *testing.T) {
	got, err := parse(t, "--json", "--filter", "main.", "a")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	err = got.Execute(context.Background())
	if err == nil || !strings.Contains(err.Error(), "--filter, --json") {
		t.Errorf("Execute = %v, want an error naming --filter and --json", err)
	}
}

func TestPipeline_BlocksShowRelocationNote(t *testing.T) {
	base := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64"})
	padded := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64", Tags: "pad"})

	for _, args := range [][]string{
		{"--blocks", "--fn", "main.main"},
		{"--blocks", "--side-by-side", "--fn", "main.main"},
	} {
		out := run(t, append(args, base, padded)...)
		if !strings.Contains(out, "bytes differ only by relocation") {
			t.Errorf("%v: want the relocation note for main.main:\n%s", args, out)
		}
	}
}

func TestMatchFuncs_FindsRenamedFunctionsByOldName(t *testing.T) {
	pairs := []ixdiff.Pair{
		{Name: "pkg.fresh", RenamedFrom: "pkg.stale"},
		{Name: "main.main"},
	}
	for _, query := range []string{"pkg.stale", "stal"} {
		got, err := matchFuncs(pairs, query)
		if err != nil || len(got) != 1 || got[0].Name != "pkg.fresh" {
			t.Errorf("matchFuncs(%q) = %v, %v; want pkg.fresh", query, got, err)
		}
	}
	_, err := matchFuncs(pairs, "pkg.stalk")
	if err == nil || !strings.Contains(err.Error(), "pkg.stale") {
		t.Errorf("matchFuncs(pkg.stalk) err = %v, want a pkg.stale suggestion", err)
	}
}

func TestPipeline_UnknownFnPrintsNothing(t *testing.T) {
	base := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64"})
	noinline := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64", GCFlags: "-l"})

	for _, bins := range [][]string{{base, noinline}, {base}} {
		var stdout strings.Builder
		args := append([]string{"--fn", "main.main", "--fn", "no.such"}, bins...)
		_, err := clingy.Environment{
			Name:   "ixdiff",
			Root:   new(cmdDiff),
			Args:   args,
			Stdout: &stdout,
			Stderr: new(strings.Builder),
		}.Run(t.Context(), nil)
		if err == nil || !strings.Contains(err.Error(), `"no.such" not found`) {
			t.Errorf("%d binaries: err = %v, want no.such not found", len(bins), err)
		}
		if stdout.Len() > 0 {
			t.Errorf("%d binaries: printed before failing:\n%s", len(bins), stdout.String())
		}
	}
}

func TestCmdDiff_Execute_VersionAndPositionalArgs(t *testing.T) {
	for _, args := range [][]string{{"--version"}, {"--version=true"}, {"--version", "a", "b"}} {
		if out := run(t, args...); !strings.Contains(out, version()) {
			t.Errorf("%q printed %q, want the version", args, out)
		}
	}
	tests := []struct {
		args []string
		want string
	}{
		// --version is the value of --fn here, not the flag.
		{[]string{"--fn", "--version", "a"}, "opening old binary"},
		{[]string{}, "missing <old> argument"},
		// An empty new path is a path, not an omitted argument.
		{[]string{"--filter", "x", "a", ""}, "opening old binary"},
	}
	for _, tt := range tests {
		err := runErr(t, tt.args...)
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%q: err = %v, want %q", tt.args, err, tt.want)
		}
	}
}
