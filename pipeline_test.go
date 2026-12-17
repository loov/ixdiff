package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/zeebo/clingy"

	"github.com/loov/disasm/objfile"
	"github.com/loov/ixdiff/internal/norm"
	"github.com/loov/ixdiff/internal/testbin"
)

// TestMain disables auto color for the whole package, so output does
// not depend on whether the test binary's stdout is a terminal. Tests
// of auto mode clear NO_COLOR themselves.
func TestMain(m *testing.M) {
	if err := os.Setenv("NO_COLOR", "1"); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}

// run executes the CLI with args and returns its stdout.
func run(t *testing.T, args ...string) string {
	t.Helper()
	var out strings.Builder
	ok, err := clingy.Environment{
		Name:   "ixdiff",
		Root:   new(cmdDiff),
		Args:   args,
		Stdout: &out,
		Stderr: &out,
	}.Run(t.Context(), nil)
	if err != nil || !ok {
		t.Fatalf("run %v: ok=%v err=%v\n%s", args, ok, err, out.String())
	}
	return out.String()
}

// runErr executes the CLI with args and returns the resulting error.
func runErr(t *testing.T, args ...string) error {
	t.Helper()
	_, err := clingy.Environment{
		Name:   "ixdiff",
		Root:   new(cmdDiff),
		Args:   args,
		Stdout: new(strings.Builder),
		Stderr: new(strings.Builder),
	}.Run(t.Context(), nil)
	return err
}

// after returns out from the first occurrence of marker on, failing
// the test when marker is missing.
func after(t *testing.T, out, marker string) string {
	t.Helper()
	i := strings.Index(out, marker)
	if i < 0 {
		t.Fatalf("output lacks %q:\n%s", marker, out)
	}
	return out[i:]
}

// tableRows returns the rows of the ranking table in out, split into
// fields: bytes, insts, spills, slots, state, function.
func tableRows(t *testing.T, out string) [][]string {
	t.Helper()
	var rows [][]string
	for _, line := range strings.Split(after(t, out, "top "), "\n")[2:] {
		if fields := strings.Fields(line); len(fields) >= 6 {
			rows = append(rows, fields)
		}
	}
	return rows
}

// diffLines counts the - and + lines of a unified diff.
func diffLines(out string) int {
	return len(regexp.MustCompile(`(?m)^[-+][0-9a-f]+: `).FindAllString(out, -1))
}

// TestPipeline_InliningComparison is the end-to-end check: comparing a
// default build against one with inlining disabled must attribute the
// difference to changed functions and added CALLs.
func TestPipeline_InliningComparison(t *testing.T) {
	base := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64"})
	noinline := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64", GCFlags: "-l"})

	out := run(t, base, noinline)

	for _, want := range []string{"functions:", "changed", "total text size delta:", "package delta:", "top "} {
		if !strings.Contains(out, want) {
			t.Errorf("summary missing %q:\n%s", want, out)
		}
	}
	// Disabling inlining outlines main.add and main.sum again.
	if !strings.Contains(out, "main.sum") {
		t.Errorf("expected main.sum among changed functions:\n%s", out)
	}

	// Added and removed functions are disassembled too, so every
	// ranked row has a numeric instruction delta.
	if table := after(t, out, "top "); strings.Contains(table, " - ") {
		t.Errorf("ranking table still has '-' instruction deltas:\n%s", table)
	}
}

func TestPipeline_SelfComparisonIsQuiet(t *testing.T) {
	base := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64"})
	out := run(t, base, base)
	if !strings.Contains(out, "0 changed") {
		t.Errorf("self comparison reported changes:\n%s", out)
	}
	if !strings.Contains(out, "total text size delta: +0 bytes") {
		t.Errorf("self comparison reported size delta:\n%s", out)
	}
}

func TestPipeline_SingleFunctionDiff(t *testing.T) {
	base := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64"})
	noinline := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64", GCFlags: "-l"})

	out := run(t, "--fn", "main.main", base, noinline)
	if !strings.Contains(out, "--- main.main") || !strings.Contains(out, "+++ main.main") {
		t.Errorf("missing diff header:\n%s", out)
	}
	if !strings.Contains(out, "@@ -") {
		t.Errorf("missing hunk headers:\n%s", out)
	}
	// Outlined calls must appear as inserted CALL lines with an
	// address column.
	if !regexp.MustCompile(`(?m)^\+[0-9a-f]+: CALL\s+main\.sum\(SB\)$`).MatchString(out) {
		t.Errorf("expected inserted CALL main.sum with address:\n%s", out)
	}

	// Side-by-side output pairs the inserted call into a marked row.
	out = run(t, "--side-by-side", "--fn", "main.main", base, noinline)
	if !regexp.MustCompile(`(?m)[|>] [0-9a-f]+: CALL\s+main\.sum\(SB\)$`).MatchString(out) {
		t.Errorf("expected marked side-by-side row for CALL main.sum:\n%s", out)
	}

	// Repeated --fn reports each function in the order given.
	out = run(t, "--fn", "main.main", "--fn", "main.sum", base, noinline)
	main, sum := strings.Index(out, "--- main.main"), strings.Index(out, "main.sum is")
	if main < 0 || sum < 0 || sum < main {
		t.Errorf("expected main.main diff followed by main.sum report:\n%s", out)
	}

	// An added function prints a full all-insert listing.
	out = run(t, "--fn", "main.sum", base, noinline)
	if !strings.Contains(out, "--- main.sum (absent)") ||
		!regexp.MustCompile(`(?m)^\+[0-9a-f]+: RET`).MatchString(out) {
		t.Errorf("expected full listing for added main.sum:\n%s", out)
	}
}

// TestPipeline_MaskSPMasksStackOffsets checks that --mask-sp reaches
// the diff output on both an SP-named architecture and one whose stack
// pointer is a numbered register (R1 on ppc64le).
func TestPipeline_MaskSPMasksStackOffsets(t *testing.T) {
	for _, arch := range []string{"amd64", "ppc64le"} {
		t.Run(arch, func(t *testing.T) {
			base := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: arch})
			noinline := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: arch, GCFlags: "-l"})

			out := run(t, "--mask-sp", "--fn", "main.main", base, noinline)
			if !strings.Contains(out, "<sp>(") {
				t.Errorf("expected masked stack displacements in diff:\n%s", out)
			}
			// Masking turns offset-only changes into equal lines.
			plain := run(t, "--fn", "main.main", base, noinline)
			if masked, unmasked := diffLines(out), diffLines(plain); masked >= unmasked {
				t.Errorf("--mask-sp diff has %d changed lines, plain has %d; want fewer", masked, unmasked)
			}
		})
	}
}

// TestPipeline_AllAppendsRankedDiffs checks that --all follows the
// summary with a diff section per ranked function: changed functions
// get hunks, added ones a full listing, and the sections appear in
// ranking-table order.
func TestPipeline_AllAppendsRankedDiffs(t *testing.T) {
	base := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64"})
	noinline := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64", GCFlags: "-l"})

	out := run(t, "--all", base, noinline)
	table := strings.Index(out, "top ")
	if table < 0 {
		t.Fatalf("missing ranking table:\n%s", out)
	}
	if !strings.Contains(out[table:], "--- main.main") || !strings.Contains(out, "@@ -") {
		t.Errorf("expected main.main diff section after the summary:\n%s", out)
	}
	if !strings.Contains(out, "main.sum is added") {
		t.Errorf("expected added-function listing section:\n%s", out)
	}

	// Sections follow the table order.
	var tableOrder, sectionOrder []int
	for _, name := range []string{"main.main", "main.sum"} {
		tableOrder = append(tableOrder, strings.Index(out[table:], " "+name+"\n"))
		sectionOrder = append(sectionOrder, strings.Index(out, "+++ "+name+" ("))
	}
	if slices.Min(tableOrder) < 0 || slices.Min(sectionOrder) < 0 {
		t.Fatalf("main.main or main.sum missing from table %v or sections %v:\n%s", tableOrder, sectionOrder, out)
	}
	if (tableOrder[0] < tableOrder[1]) != (sectionOrder[0] < sectionOrder[1]) {
		t.Errorf("section order does not match table order:\n%s", out)
	}

	// --all --json attaches the diff to every ranked function.
	var report struct {
		Functions []struct {
			Name  string `json:"name"`
			State string `json:"state"`
			Diff  []any  `json:"diff"`
		} `json:"functions"`
	}
	if err := json.Unmarshal([]byte(run(t, "--all", "--json", base, noinline)), &report); err != nil {
		t.Fatalf("unmarshal --all --json: %v", err)
	}
	for _, fn := range report.Functions {
		if len(fn.Diff) == 0 {
			t.Errorf("ranked %s function %s has no diff in --all --json", fn.State, fn.Name)
		}
	}
}

// TestPipeline_BlocksSideBySide checks that --blocks renders its
// unmatched-instruction diff as two columns when --side-by-side is
// also given, instead of silently falling back to unified output.
func TestPipeline_BlocksSideBySide(t *testing.T) {
	base := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64"})
	noinline := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64", GCFlags: "-l"})

	out := run(t, "--blocks", "--side-by-side", "--fn", "main.main", base, noinline)
	if !regexp.MustCompile(`(?m)[|>] [0-9a-f]+: `).MatchString(out) {
		t.Errorf("expected side-by-side marker rows with --blocks:\n%s", out)
	}
	if regexp.MustCompile(`(?m)^\+[0-9a-f]+: `).MatchString(out) {
		t.Errorf("unexpected unified insert lines with --blocks --side-by-side:\n%s", out)
	}
}

// TestPipeline_BlocksSplitsOnRISCV checks that block splitting works
// on an architecture whose returns and jumps decode under raw
// mnemonics absent from the terminator set (riscv64 JAL/JALR): the
// rendered RET of real main.main code must end its block, and the
// end-to-end --blocks diff must shrink against the plain one by
// matching unchanged blocks away.
func TestPipeline_BlocksSplitsOnRISCV(t *testing.T) {
	base := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "riscv64"})
	noinline := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "riscv64", GCFlags: "-l"})

	bin, err := objfile.Open(base)
	if err != nil {
		t.Fatalf("open %s: %v", base, err)
	}
	defer bin.Close()
	fn := bin.Func("main.main")
	insts, err := bin.Disassemble(fn)
	if err != nil {
		t.Fatalf("disassemble main.main: %v", err)
	}
	nl := norm.NormalizeLines(fn.Name, insts, norm.Options{})
	ends := blockEnds(nl, insts)
	for i, in := range insts {
		if in.Text == "RET" && !ends[i] {
			t.Errorf("RET at %x (raw op %s) does not end a block", in.Addr, in.Op)
		}
	}

	plain := run(t, "--fn", "main.main", base, noinline)
	blocks := run(t, "--blocks", "--fn", "main.main", base, noinline)
	if strings.Count(blocks, "\n") >= strings.Count(plain, "\n") {
		t.Errorf("--blocks output is not smaller than the plain diff; block splitting degraded:\nplain:\n%s\nblocks:\n%s", plain, blocks)
	}
}

// TestPipeline_StateFilterAndNameSort checks the table-scoping flags:
// --state keeps only the requested states and --sort name orders the
// table alphabetically for stable CI output.
func TestPipeline_StateFilterAndNameSort(t *testing.T) {
	base := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64"})
	noinline := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64", GCFlags: "-l"})

	out := run(t, "--state", "added", base, noinline)
	table := after(t, out, "top ")
	if strings.Contains(table, " changed ") || strings.Contains(table, " removed ") {
		t.Errorf("--state added table contains other states:\n%s", table)
	}
	if !strings.Contains(table, " added ") {
		t.Errorf("--state added table has no added functions:\n%s", table)
	}

	out = run(t, "--sort", "name", base, noinline)
	if !strings.Contains(after(t, out, "top "), "by name:") {
		t.Errorf("expected name-ordered table header:\n%s", out)
	}
	var names []string
	for _, row := range tableRows(t, out) {
		names = append(names, row[5])
	}
	if len(names) < 2 || !slices.IsSorted(names) {
		t.Errorf("table rows not sorted by name: %v", names)
	}

	// Validation runs before the binaries open, so dummy paths do.
	if err := runErr(t, "--state", "bogus", "a", "b"); err == nil || !strings.Contains(err.Error(), "unknown --state") {
		t.Errorf("--state bogus: err = %v, want unknown --state", err)
	}
}

func TestPipeline_MissingFunctionErrors(t *testing.T) {
	base := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64"})
	err := runErr(t, "--fn", "main.doesNotExist", base, base)
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("--fn main.doesNotExist: err = %v, want not found", err)
	}
}

func TestPipeline_ArchitectureMismatchErrors(t *testing.T) {
	amd64 := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64"})
	arm64 := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "arm64"})
	err := runErr(t, amd64, arm64)
	if err == nil || !strings.Contains(err.Error(), "architecture mismatch") {
		t.Errorf("comparing amd64 to arm64: err = %v, want architecture mismatch", err)
	}
}

func TestPipeline_UnknownColorModeErrors(t *testing.T) {
	// The palette resolves before the binaries open, so dummy paths do.
	if err := runErr(t, "--color", "bogus", "a", "b"); err == nil || !strings.Contains(err.Error(), "unknown color mode") {
		t.Errorf("--color bogus: err = %v, want unknown color mode", err)
	}
}

func TestPipeline_InvalidFilterRegexpErrors(t *testing.T) {
	base := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64"})
	err := runErr(t, "--filter", "~[", base, base)
	if err == nil || !strings.Contains(err.Error(), "invalid --filter") {
		t.Errorf("--filter ~[: err = %v, want invalid --filter", err)
	}
}

// TestPipeline_VersionFlagPrintsVersion covers the clingy --version
// flag. The bare `ixdiff --version` shortcut lives in main() and is
// not reachable from tests; this exercises the flag path it mirrors.
func TestPipeline_VersionFlagPrintsVersion(t *testing.T) {
	// Execute returns before opening the binaries, so dummy paths do.
	out := run(t, "--version", "a", "b")
	if got, want := strings.TrimSpace(out), version(); got == "" || got != want {
		t.Errorf("--version printed %q, want %q", got, want)
	}
}

// TestPipeline_MultiArchSmoke runs the summary and a single-function
// diff on every supported architecture, checking the whole pipeline
// (open, decode, normalize, diff) holds together beyond amd64.
func TestPipeline_MultiArchSmoke(t *testing.T) {
	targets := []struct{ goos, goarch string }{
		{"linux", "amd64"}, {"linux", "arm64"}, {"linux", "arm"},
		{"linux", "386"}, {"linux", "riscv64"}, {"linux", "loong64"},
		{"linux", "s390x"}, {"linux", "ppc64"}, {"linux", "ppc64le"},
		{"wasip1", "wasm"},
	}
	for _, tt := range targets {
		t.Run(tt.goarch, func(t *testing.T) {
			base := testbin.Build(t, testbin.Config{GOOS: tt.goos, GOARCH: tt.goarch})
			noinline := testbin.Build(t, testbin.Config{GOOS: tt.goos, GOARCH: tt.goarch, GCFlags: "-l"})

			summary := run(t, base, noinline)
			if !strings.Contains(summary, "changed") || !strings.Contains(summary, "total text size delta:") {
				t.Errorf("implausible summary:\n%s", summary)
			}
			fn := run(t, "--fn", "main.main", base, noinline)
			if !strings.Contains(fn, "@@ -") {
				t.Errorf("main.main diff has no hunks:\n%s", fn)
			}
		})
	}
}

func TestPipeline_ColorModes(t *testing.T) {
	base := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64"})
	noinline := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64", GCFlags: "-l"})

	// Auto mode must judge the writer the output goes to, which here
	// is never a terminal, even when the test binary's stdout is.
	t.Setenv("NO_COLOR", "")
	plain := run(t, "--fn", "main.main", base, noinline)
	if strings.Contains(plain, "\x1b[") {
		t.Error("default (non-tty) output contains escape codes")
	}
	colored := run(t, "--color", "always", "--fn", "main.main", base, noinline)
	if !strings.Contains(colored, "\x1b[32m") || !strings.Contains(colored, "\x1b[31m") {
		t.Error("--color always output lacks insert/delete colors")
	}
	if out := run(t, "--color", "never", "--fn", "main.main", base, noinline); strings.Contains(out, "\x1b[") {
		t.Error("--color never output contains escape codes")
	}
}

func TestPipeline_FilterScopesSummary(t *testing.T) {
	base := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64"})
	noinline := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64", GCFlags: "-l"})

	out := run(t, "--filter", "main.", base, noinline)
	if strings.Contains(out, "runtime.") || strings.Contains(out, "slices.") {
		t.Errorf("--filter main. leaked other packages:\n%s", out)
	}
	if !strings.Contains(out, "main.sum") {
		t.Errorf("--filter main. lost main functions:\n%s", out)
	}

	if out := run(t, "--filter", "~^main\\.(sum|add)$", base, noinline); !strings.Contains(out, "main.sum") {
		t.Errorf("regexp filter did not match main.sum:\n%s", out)
	}
}

func TestPipeline_JSONOutput(t *testing.T) {
	base := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64"})
	noinline := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64", GCFlags: "-l"})

	var summary struct {
		Arch   string `json:"arch"`
		Counts struct {
			Identical int `json:"identical"`
			Changed   int `json:"changed"`
		} `json:"counts"`
		SizeDelta int64          `json:"size_delta"`
		OpDelta   map[string]int `json:"op_delta"`
		Functions []struct {
			Name      string `json:"name"`
			State     string `json:"state"`
			SizeDelta int64  `json:"size_delta"`
			InstDelta *int   `json:"inst_delta"`
		} `json:"functions"`
	}
	if err := json.Unmarshal([]byte(run(t, "--json", base, noinline)), &summary); err != nil {
		t.Fatalf("summary is not valid JSON: %v", err)
	}
	if summary.Arch != "amd64" || summary.Counts.Identical == 0 || summary.Counts.Changed == 0 {
		t.Errorf("implausible summary: %+v", summary)
	}
	if len(summary.Functions) == 0 || summary.Functions[0].InstDelta == nil {
		t.Errorf("ranked functions missing inst_delta: %+v", summary.Functions)
	}

	var funcs []struct {
		Name  string `json:"name"`
		State string `json:"state"`
		Diff  []struct {
			Op   string `json:"op"`
			Text string `json:"text"`
		} `json:"diff"`
	}
	if err := json.Unmarshal([]byte(run(t, "--json", "--fn", "main.main", base, noinline)), &funcs); err != nil {
		t.Fatalf("--fn output is not valid JSON: %v", err)
	}
	if len(funcs) != 1 || funcs[0].State != "changed" || len(funcs[0].Diff) == 0 {
		t.Errorf("expected one changed function with a diff: %+v", funcs)
	}

	// A function named twice is reported once.
	funcs = nil
	if err := json.Unmarshal([]byte(run(t, "--json", "--fn", "main.main", "--fn", "main.main", base, noinline)), &funcs); err != nil {
		t.Fatalf("--fn output is not valid JSON: %v", err)
	}
	if len(funcs) != 1 {
		t.Errorf("repeated --fn main.main gave %d reports, want 1", len(funcs))
	}
	text := run(t, "--fn", "main.main", "--fn", "main.main", base, noinline)
	if n := strings.Count(text, "main.main"); n != strings.Count(run(t, "--fn", "main.main", base, noinline), "main.main") {
		t.Errorf("repeated --fn main.main printed the function more than once:\n%s", text)
	}

	// The summary keys are present even when nothing changed, and the
	// ranking parameters say whether functions may be truncated.
	var empty map[string]json.RawMessage
	if err := json.Unmarshal([]byte(run(t, "--json", "--top", "7", base, base)), &empty); err != nil {
		t.Fatalf("self comparison is not valid JSON: %v", err)
	}
	for key, want := range map[string]string{
		"packages":  "[]",
		"op_delta":  "{}",
		"functions": "[]",
		"top":       "7",
		"sort":      `"size"`,
	} {
		if got := string(empty[key]); got != want {
			t.Errorf("self comparison %s = %s, want %s", key, got, want)
		}
	}
}

func TestPipeline_TopAndSortFlags(t *testing.T) {
	base := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64"})
	noinline := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64", GCFlags: "-l"})

	// Each sort key orders the table by descending |delta| of its
	// column.
	for column, key := range []string{"size", "insts", "spills", "slots"} {
		t.Run(key, func(t *testing.T) {
			out := run(t, "--top", "3", "--sort", key, base, noinline)
			if !strings.Contains(out, "by "+key+" delta:") {
				t.Errorf("missing %s ranking table:\n%s", key, out)
			}
			rows := tableRows(t, out)
			if len(rows) < 1 || len(rows) > 3 {
				t.Fatalf("ranking table has %d rows, want 1 to 3:\n%s", len(rows), out)
			}
			var deltas []int
			for _, row := range rows {
				d, err := strconv.Atoi(row[column])
				if err != nil {
					t.Fatalf("row %v: %v", row, err)
				}
				deltas = append(deltas, -abs(d))
			}
			if !slices.IsSorted(deltas) {
				t.Errorf("table not ordered by |%s delta|:\n%s", key, out)
			}
		})
	}
}

// TestPipeline_SingleBinary checks that one argument yields stats and
// --fn yields a plain disassembly.
func TestPipeline_SingleBinary(t *testing.T) {
	bin := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64"})

	out := run(t, bin)
	for _, want := range []string{"arch: amd64", "functions: ", "total text size:", "instructions by opcode:", "packages by size:", "top "} {
		if !strings.Contains(out, want) {
			t.Errorf("stats missing %q:\n%s", want, out)
		}
	}

	out = run(t, "--fn", "main.main", bin)
	if !strings.HasPrefix(out, "main.main (") || !strings.Contains(out, "CALL") {
		t.Errorf("unexpected listing:\n%s", out)
	}

	if err := runErr(t, "--fn", "no.such", bin); err == nil {
		t.Error("expected error for unknown function")
	}
}

// TestPipeline_AmbiguousAndIdenticalFunctions checks --fn values that
// do not resolve to one changed function: a substring matching several
// functions lists them without diffs, and an identical function gets a
// note.
func TestPipeline_AmbiguousAndIdenticalFunctions(t *testing.T) {
	base := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64"})
	noinline := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64", GCFlags: "-l"})

	out := run(t, "--fn", "main.", base, noinline)
	if !regexp.MustCompile(`"main\." matches \d+ functions:`).MatchString(out) ||
		!regexp.MustCompile(`(?m)^  changed +-?\+?\d+ bytes  main\.main$`).MatchString(out) {
		t.Errorf("expected ambiguous match listing:\n%s", out)
	}
	if strings.Contains(out, "@@ ") {
		t.Errorf("ambiguous match printed a diff:\n%s", out)
	}

	var funcs []struct {
		Name string `json:"name"`
		Diff []any  `json:"diff"`
	}
	if err := json.Unmarshal([]byte(run(t, "--json", "--fn", "main.", base, noinline)), &funcs); err != nil {
		t.Fatalf("--json --fn main. is not valid JSON: %v", err)
	}
	if len(funcs) < 2 {
		t.Errorf("expected several JSON reports for main.: %+v", funcs)
	}
	for _, fn := range funcs {
		if len(fn.Diff) > 0 {
			t.Errorf("ambiguous JSON match %s carries a diff", fn.Name)
		}
	}

	out = run(t, "--fn", "main.", base)
	if !regexp.MustCompile(`"main\." matches \d+ functions:`).MatchString(out) {
		t.Errorf("expected ambiguous match listing in single-binary mode:\n%s", out)
	}

	out = run(t, "--fn", "main.main", base, base)
	if strings.TrimSpace(out) != "main.main is byte-identical in both binaries" {
		t.Errorf("expected identical note, got:\n%s", out)
	}
}

// TestPipeline_RelocationOnly checks the pad fixture, which shifts
// every later function: main.main differs only by relocation, which
// the text diff notes instead of printing hunks and the JSON marks.
func TestPipeline_RelocationOnly(t *testing.T) {
	base := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64"})
	pad := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64", Tags: "pad"})

	const note = "bytes differ only by relocation; normalized assembly is identical"
	for _, args := range [][]string{{}, {"--side-by-side"}} {
		out := run(t, append(args, "--fn", "main.main", base, pad)...)
		if !strings.Contains(out, note) || strings.Contains(out, "@@ ") {
			t.Errorf("%v: expected relocation note without hunks:\n%s", args, out)
		}
	}

	var funcs []struct {
		State          string `json:"state"`
		RelocationOnly bool   `json:"relocation_only"`
		Diff           []any  `json:"diff"`
	}
	if err := json.Unmarshal([]byte(run(t, "--json", "--fn", "main.main", base, pad)), &funcs); err != nil {
		t.Fatalf("--json --fn main.main is not valid JSON: %v", err)
	}
	if len(funcs) != 1 || funcs[0].State != "changed" || !funcs[0].RelocationOnly || len(funcs[0].Diff) != 0 {
		t.Errorf("expected one relocation-only report without a diff: %+v", funcs)
	}

	// Relocations are counted in the summary but never ranked.
	out := run(t, "--state", "changed", "--sort", "name", "--top", "100000", base, pad)
	if regexp.MustCompile(`\(\+0 relocations\)`).MatchString(out) {
		t.Errorf("expected relocation-only pairs in the summary counts:\n%s", out)
	}
	for _, row := range tableRows(t, out) {
		if row[5] == "main.main" {
			t.Errorf("relocation-only main.main is ranked:\n%s", out)
		}
	}
}

// TestPipeline_AllWithRenderers checks that --all diff sections honor
// --side-by-side and --blocks.
func TestPipeline_AllWithRenderers(t *testing.T) {
	base := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64"})
	noinline := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64", GCFlags: "-l"})
	pad := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64", Tags: "pad"})

	out := run(t, "--all", "--side-by-side", base, noinline)
	if !regexp.MustCompile(`(?m)[|>] [0-9a-f]+: CALL\s+main\.sum\(SB\)$`).MatchString(out) {
		t.Errorf("expected side-by-side rows in --all sections:\n%s", out)
	}
	if regexp.MustCompile(`(?m)^[-+][0-9a-f]+: `).MatchString(after(t, out, "--- main.main")) {
		t.Errorf("unexpected unified lines in --all --side-by-side:\n%s", out)
	}

	// The pad fixture shifts code inside fmt functions, so --blocks
	// reports some unchanged blocks as moved instead of diffing them.
	out = run(t, "--all", "--blocks", "--top", "100000", base, pad)
	if !regexp.MustCompile(`(?m)^block of \d+ unchanged insts moved: [0-9a-f]+ -> [0-9a-f]+$`).MatchString(out) {
		t.Errorf("expected moved-block notes in --all --blocks:\n%s", out)
	}
}

func TestPipeline_Profiles(t *testing.T) {
	base := testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: "amd64"})
	dir := t.TempDir()
	cpu, mem := filepath.Join(dir, "cpu.pprof"), filepath.Join(dir, "mem.pprof")
	run(t, "--cpuprofile", cpu, "--memprofile", mem, base, base)
	for _, path := range []string{cpu, mem} {
		if info, err := os.Stat(path); err != nil || info.Size() == 0 {
			t.Errorf("profile %s: info=%v err=%v, want a non-empty file", path, info, err)
		}
	}
}
