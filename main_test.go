package main

import (
	"context"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"slices"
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
	}.Run(t.Context(), nil)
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
	}.Run(t.Context(), nil)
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
		t.Errorf("help output drifted from %s (-want +got);\nupdate README.md and rerun with go test . -update:\n%s", golden, diff)
	}
}

func TestCmdDiff_Execute_RejectsUnknownSortOrder(t *testing.T) {
	got, err := parse(t, "--sort", "bogus", "a", "b")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := got.Execute(t.Context()); err == nil || !strings.Contains(err.Error(), "unknown sort order") {
		t.Errorf("Execute with --sort bogus = %v, want an unknown sort order error", err)
	}
}

func TestCmdDiff_Execute_RejectsNegativeTop(t *testing.T) {
	got, err := parse(t, "--top", "-1", "a", "b")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	err = got.Execute(t.Context())
	if err == nil || !strings.Contains(err.Error(), "--top") {
		t.Errorf("Execute with --top -1 = %v, want a --top error", err)
	}
}

func TestCmdDiff_Execute_SingleBinaryRejectsComparisonFlags(t *testing.T) {
	got, err := parse(t, "--json", "--filter", "main.", "a")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	err = got.Execute(t.Context())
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

// TestCmdDiff_CheckFlags_RejectsIgnoredFlags decides, for every flag and
// mode, whether the flag is used or rejected; a flag missing from the
// table fails the test, so a new flag must be decided here too.
func TestCmdDiff_CheckFlags_RejectsIgnoredFlags(t *testing.T) {
	modes := []struct {
		name string
		args []string
	}{
		{"single", []string{"a"}},
		{"single --fn", []string{"--fn", "x", "a"}},
		{"two", []string{"a", "b"}},
		{"two --fn", []string{"--fn", "x", "a", "b"}},
		{"two --json", []string{"--json", "a", "b"}},
	}
	const A, R = false, true // accepted, rejected
	type row struct {
		args   []string
		reject [5]bool // indexed like modes
	}
	flags := []row{
		{[]string{"--fn", "y"}, [5]bool{A, A, A, A, A}},
		{[]string{"--filter", "x"}, [5]bool{R, R, A, R, A}},
		{[]string{"--top", "5"}, [5]bool{A, R, A, R, A}},
		{[]string{"--sort", "name"}, [5]bool{R, R, A, R, A}},
		{[]string{"--state", "added"}, [5]bool{R, R, A, R, A}},
		{[]string{"--mask-sp"}, [5]bool{R, R, A, A, A}},
		{[]string{"--json"}, [5]bool{R, R, A, A, A}},
		{[]string{"--side-by-side"}, [5]bool{R, R, A, A, R}},
		{[]string{"--blocks"}, [5]bool{R, R, A, A, R}},
		{[]string{"--all"}, [5]bool{R, R, A, R, A}},
		{[]string{"--color", "always"}, [5]bool{R, R, A, A, R}},
		{[]string{"--version"}, [5]bool{A, A, A, A, A}},
		{[]string{"--cpuprofile", "cpu.out"}, [5]bool{A, A, A, A, A}},
		{[]string{"--memprofile", "mem.out"}, [5]bool{A, A, A, A, A}},
	}

	var help strings.Builder
	_, err := clingy.Environment{
		Name:   "ixdiff",
		Root:   new(cmdDiff),
		Args:   []string{"-h", "--advanced"},
		Stdout: &help,
		Stderr: new(strings.Builder),
	}.Run(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`(?m)^\s+(?:-\w, )?(--[\w-]+)`).FindAllStringSubmatch(help.String(), -1) {
		name := m[1]
		if name == "--help" || name == "--advanced" {
			continue
		}
		if !slices.ContainsFunc(flags, func(f row) bool { return f.args[0] == name }) {
			t.Errorf("flag %s has no row in the table", name)
		}
	}

	for _, f := range flags {
		for i, m := range modes {
			args := append(slices.Clone(f.args), m.args...)
			c, err := parse(t, args...)
			if err != nil || c == nil {
				t.Fatalf("parse %q: %v", args, err)
			}
			err = c.checkFlags()
			switch {
			case f.reject[i] && (err == nil || !strings.Contains(err.Error(), f.args[0])):
				t.Errorf("%q: err = %v, want a rejection naming %s", args, err, f.args[0])
			case !f.reject[i] && err != nil:
				t.Errorf("%q: unexpected rejection: %v", args, err)
			}
		}
	}
}

func TestRunCLI_UsageGoesToStderrOnlyOnError(t *testing.T) {
	tests := []struct {
		args              []string
		wantCode          int
		wantOut, wantErr  string
		stdoutMustBeEmpty bool
	}{
		{args: []string{"-h"}, wantCode: 0, wantOut: "Usage:"},
		{args: []string{"--top", "x", "a", "b"}, wantCode: 1, wantErr: "Usage:", stdoutMustBeEmpty: true},
		{args: []string{"--sort", "bogus", "a", "b"}, wantCode: 1, wantErr: "unknown sort order", stdoutMustBeEmpty: true},
	}
	for _, tt := range tests {
		var stdout, stderr strings.Builder
		code := runCLI(t.Context(), tt.args, &stdout, &stderr)
		if code != tt.wantCode {
			t.Errorf("%q: exit code %d, want %d", tt.args, code, tt.wantCode)
		}
		if !strings.Contains(stdout.String(), tt.wantOut) {
			t.Errorf("%q: stdout %q, want %q", tt.args, stdout.String(), tt.wantOut)
		}
		if !strings.Contains(stderr.String(), tt.wantErr) {
			t.Errorf("%q: stderr %q, want %q", tt.args, stderr.String(), tt.wantErr)
		}
		if tt.stdoutMustBeEmpty && stdout.Len() > 0 {
			t.Errorf("%q: stdout should be empty, got %q", tt.args, stdout.String())
		}
	}
}

func TestRunCLI_ProfileWriteErrorsFail(t *testing.T) {
	bin := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64"})
	missing := filepath.Join(t.TempDir(), "no", "such", "dir", "prof.out")
	for _, flag := range []string{"--cpuprofile", "--memprofile"} {
		var stdout, stderr strings.Builder
		code := runCLI(t.Context(), []string{flag, missing, bin}, &stdout, &stderr)
		if code != 1 || !strings.Contains(stderr.String(), "prof.out") {
			t.Errorf("%s to a missing dir: code %d, stderr %q; want exit 1 naming the file", flag, code, stderr.String())
		}
	}
}

func TestPipeline_SingleBinaryTopZeroOmitsTable(t *testing.T) {
	bin := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64"})
	if out := run(t, "--top", "0", bin); strings.Contains(out, "functions by size") {
		t.Errorf("--top 0 printed a function table header:\n%s", out)
	}
}
