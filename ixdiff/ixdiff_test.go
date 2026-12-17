package ixdiff_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/loov/disasm/objfile"

	"github.com/loov/ixdiff/internal/testbin"
	"github.com/loov/ixdiff/ixdiff"
)

// open opens the fixture binary built with cfg and closes it with the
// test.
func open(t *testing.T, cfg testbin.Config) *ixdiff.Binary {
	t.Helper()
	bin, err := ixdiff.Open(testbin.Build(t, cfg))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = bin.Close() })
	return bin
}

// compare compares the fixture binaries built with the two configs.
func compare(t *testing.T, oldCfg, newCfg testbin.Config) *ixdiff.Diff {
	t.Helper()
	d, err := ixdiff.Compare(open(t, oldCfg), open(t, newCfg), nil)
	if err != nil {
		t.Fatalf("Compare: %v", err)
	}
	return d
}

var (
	base     = testbin.Config{GOOS: "linux", GOARCH: "amd64"}
	noinline = testbin.Config{GOOS: "linux", GOARCH: "amd64", GCFlags: "-l"}
	padded   = testbin.Config{GOOS: "linux", GOARCH: "amd64", Tags: "pad"}
)

func TestBinary_OpenReportsLayout(t *testing.T) {
	bin := open(t, base)

	if got := bin.Arch(); got != "amd64" {
		t.Errorf("Arch = %q, want amd64", got)
	}
	if bin.Path() == "" {
		t.Error("Path is empty")
	}

	funcs := bin.Funcs()
	if len(funcs) == 0 {
		t.Fatal("no functions")
	}
	for i := 1; i < len(funcs); i++ {
		if funcs[i].Addr < funcs[i-1].Addr {
			t.Fatalf("Funcs not in address order at %d: %x after %x",
				i, funcs[i].Addr, funcs[i-1].Addr)
		}
	}

	main, ok := bin.Func("main.main")
	if !ok {
		t.Fatal("Func(main.main) not found")
	}
	if main.Package != "main" || main.Size <= 0 || len(main.Code()) != int(main.Size) {
		t.Errorf("main.main = {Package: %q, Size: %d, len(Code): %d}, want package main with matching sizes",
			main.Package, main.Size, len(main.Code()))
	}

	insts, err := main.Text()
	if err != nil || len(insts) == 0 {
		t.Fatalf("Text = %d insts, %v; want some instructions", len(insts), err)
	}
	if insts[0].Addr != main.Addr || insts[0].Text == "" {
		t.Errorf("first inst = %+v, want text at %x", insts[0], main.Addr)
	}
	ops, err := main.Ops()
	if err != nil || ops.Total() == 0 {
		t.Fatalf("Ops = %v, %v; want a non-empty histogram", ops, err)
	}
	if _, ok := ops["BYTE"]; ok {
		t.Error("Ops includes BYTE pseudo-instructions")
	}

	if got := bin.TextBytes(); got <= 0 {
		t.Errorf("TextBytes = %d, want positive", got)
	}
}

// TestBinary_TextBytesAndPaddingCoverTheTextSpan checks that function
// bytes and padding together account for the whole span from the first
// function to the end of the last, including ABI wrappers that share
// the name of the function they wrap.
func TestBinary_TextBytesAndPaddingCoverTheTextSpan(t *testing.T) {
	bin := open(t, base)
	funcs := bin.Object().Funcs

	names := map[string]bool{}
	dups := 0
	for _, f := range funcs {
		if names[f.Name] {
			dups++
		}
		names[f.Name] = true
	}
	if dups == 0 {
		t.Fatal("fixture has no duplicate-named functions; test is vacuous")
	}

	var end uint64
	for _, f := range funcs {
		end = max(end, f.Addr+f.Size)
	}
	span := int64(end - funcs[0].Addr)
	pad := bin.Padding()
	if got := bin.TextBytes() + pad.Align + pad.Large; got != span {
		t.Errorf("TextBytes %d + Padding %+v = %d, want text span %d",
			bin.TextBytes(), pad, got, span)
	}
}

func TestFunc_StatsMatchesSeparateMethods(t *testing.T) {
	bin := open(t, base)
	for _, f := range bin.Funcs() {
		st, err := f.Stats()
		if err != nil {
			t.Fatalf("Stats(%s): %v", f.Name, err)
		}
		ops, err := f.Ops()
		if err != nil {
			t.Fatalf("Ops(%s): %v", f.Name, err)
		}
		spills, err := f.Spills()
		if err != nil {
			t.Fatalf("Spills(%s): %v", f.Name, err)
		}
		slots, err := f.StackSlots()
		if err != nil {
			t.Fatalf("StackSlots(%s): %v", f.Name, err)
		}
		want := ixdiff.Stats{Ops: ops, Spills: spills, StackSlots: slots}
		if diff := cmp.Diff(want, st); diff != "" {
			t.Fatalf("Stats(%s) mismatch (-want +got):\n%s", f.Name, diff)
		}
	}
}

// TestFunc_TextDecodesVEXMULXQ lists a function containing the
// VEX-encoded MULXQ that bits.Mul64 can compile to at GOAMD64=v3.
// Undecoded, it surfaces as BYTE pseudo-instructions followed by
// garbage decoded from mid-instruction offsets.
func TestFunc_TextDecodesVEXMULXQ(t *testing.T) {
	bin := open(t, testbin.Config{GOOS: "linux", GOARCH: "amd64", Tags: "mulx"})
	f, ok := bin.Func("main.mul64")
	if !ok {
		t.Fatal("Func(main.mul64) not found")
	}
	insts, err := f.Text()
	if err != nil {
		t.Fatalf("Text: %v", err)
	}
	var mulx bool
	for _, in := range insts {
		if strings.HasPrefix(in.Text, "BYTE") {
			t.Errorf("undecoded bytes at %#x: %s", in.Addr, in.Text)
		}
		mulx = mulx || strings.HasPrefix(in.Text, "MULXQ ")
	}
	if !mulx {
		t.Errorf("main.mul64 has no MULXQ; listing: %+v", insts)
	}
}

func TestCompare_ClassifiesEveryPair(t *testing.T) {
	d := compare(t, base, noinline)

	pairs := d.Pairs()
	counts := map[ixdiff.State]int{}
	for _, p := range pairs {
		counts[p.State]++
	}
	total := 0
	for s, n := range counts {
		if s < ixdiff.Identical || s > ixdiff.Removed {
			t.Errorf("unexpected state %v", s)
		}
		total += n
	}
	if total != len(pairs) {
		t.Errorf("state counts sum to %d, want len(Pairs) = %d", total, len(pairs))
	}
	for _, s := range []ixdiff.State{ixdiff.Identical, ixdiff.Changed, ixdiff.Added} {
		if counts[s] == 0 {
			t.Errorf("no %v pairs; comparison is vacuous", s)
		}
	}
	// The reverse comparison sees the outlined functions as removed.
	reverse := compare(t, noinline, base)
	removed := 0
	for _, p := range reverse.Pairs() {
		if p.State == ixdiff.Removed {
			removed++
		}
	}
	if removed == 0 {
		t.Error("reverse comparison has no removed pairs")
	}
}

func TestCompare_PadShiftIsRelocationOnly(t *testing.T) {
	d := compare(t, base, padded)
	reloc := 0
	for _, p := range d.Pairs() {
		if p.State == ixdiff.RelocationOnly {
			reloc++
			if p.InstDelta != 0 || len(p.OpDelta) != 0 {
				t.Errorf("%s: relocation-only pair has deltas: %d %v", p.Name, p.InstDelta, p.OpDelta)
			}
			lines, err := d.Lines(p)
			if err != nil || lines != nil {
				t.Errorf("%s: Lines = %d lines, %v; want none", p.Name, len(lines), err)
			}
		}
	}
	if reloc == 0 {
		t.Error("layout shift produced no relocation-only pairs")
	}
}

func TestDiff_LinesPerState(t *testing.T) {
	// Removed pairs only appear in the reverse comparison, and
	// relocation-only pairs in the padded one.
	diffs := []*ixdiff.Diff{
		compare(t, base, noinline),
		compare(t, noinline, base),
		compare(t, base, padded),
	}
	seen := map[ixdiff.State]bool{}
	for _, d := range diffs {
		for _, p := range d.Pairs() {
			if seen[p.State] {
				continue
			}
			seen[p.State] = true
			lines, err := d.Lines(p)
			if err != nil {
				t.Fatalf("Lines(%s): %v", p.Name, err)
			}
			switch p.State {
			case ixdiff.Identical, ixdiff.RelocationOnly:
				if lines != nil {
					t.Errorf("%s: %v pair has %d lines", p.Name, p.State, len(lines))
				}
			case ixdiff.Changed:
				if len(lines) == 0 {
					t.Errorf("%s: changed pair has no lines", p.Name)
				}
			case ixdiff.Added, ixdiff.Removed:
				want := ixdiff.Insert
				if p.State == ixdiff.Removed {
					want = ixdiff.Delete
				}
				if len(lines) == 0 {
					t.Errorf("%s: %v pair has no listing", p.Name, p.State)
				}
				for _, l := range lines {
					if l.Op != want {
						t.Fatalf("%s: %v pair has line %+v, want only %v", p.Name, p.State, l, want)
					}
				}
			}
		}
	}
	for _, s := range []ixdiff.State{ixdiff.Identical, ixdiff.RelocationOnly, ixdiff.Changed, ixdiff.Added, ixdiff.Removed} {
		if !seen[s] {
			t.Errorf("no %v pair in the fixtures; its Lines case is untested", s)
		}
	}
}

func TestSummarize_TotalsPairs(t *testing.T) {
	pairs := []ixdiff.Pair{
		{Name: "a.f", State: ixdiff.Identical},
		{Name: "a.g", State: ixdiff.RelocationOnly},
		{Name: "a.h", State: ixdiff.Changed, SizeDelta: 16, InstDelta: 2, SpillDelta: 1, SlotDelta: 2,
			OpDelta: ixdiff.OpCount{"CALL": 1, "MOV": 1}},
		{Name: "b.f", State: ixdiff.Added, SizeDelta: 32, InstDelta: 3,
			OpDelta: ixdiff.OpCount{"MOV": 2, "RET": 1}},
		{Name: "b.g", State: ixdiff.Removed, SizeDelta: -8, InstDelta: -2, SpillDelta: -3,
			OpDelta: ixdiff.OpCount{"CALL": -1, "RET": -1}},
	}
	want := ixdiff.Summary{
		Counts: map[ixdiff.State]int{
			ixdiff.Identical: 1, ixdiff.RelocationOnly: 1, ixdiff.Changed: 1,
			ixdiff.Added: 1, ixdiff.Removed: 1,
		},
		SizeDelta:  40,
		InstDelta:  3,
		SpillDelta: -2,
		SlotDelta:  2,
		Ops:        ixdiff.OpCount{"MOV": 3},
	}
	if diff := cmp.Diff(want, ixdiff.Summarize(pairs)); diff != "" {
		t.Errorf("Summarize mismatch (-want +got):\n%s", diff)
	}

	empty := ixdiff.Summarize(nil)
	if empty.Counts == nil || empty.Ops == nil {
		t.Errorf("Summarize(nil) = %+v, want non-nil maps", empty)
	}
}

func TestPackageDeltas_OrdersAndExcludes(t *testing.T) {
	pairs := []ixdiff.Pair{
		{Name: "a.f", State: ixdiff.Changed, SizeDelta: 8, InstDelta: 1},
		{Name: "a.g", State: ixdiff.Added, SizeDelta: 8, InstDelta: 2},
		{Name: "a.h", State: ixdiff.Identical},
		{Name: "b.f", State: ixdiff.Removed, SizeDelta: -16, SpillDelta: -1},
		{Name: "c.f", State: ixdiff.Changed, SizeDelta: 24, SlotDelta: 2},
		{Name: "c.g", State: ixdiff.RelocationOnly},
		{Name: "d.f", State: ixdiff.Identical},
		{Name: "e.f", State: ixdiff.RelocationOnly},
		{Name: "x_cgo_init", State: ixdiff.Changed, SizeDelta: 1},
		{Name: "crosscall2", State: ixdiff.Changed, SizeDelta: 2},
	}
	want := []ixdiff.PackageDelta{
		{Name: "c", SizeDelta: 24, SlotDelta: 2, Changed: 1},
		// a and b tie on |size delta| and order by name.
		{Name: "a", SizeDelta: 16, InstDelta: 3, Changed: 1, Added: 1},
		{Name: "b", SizeDelta: -16, SpillDelta: -1, Removed: 1},
		// Symbols without a package share one bucket.
		{Name: "", SizeDelta: 3, Changed: 2},
	}
	if diff := cmp.Diff(want, ixdiff.PackageDeltas(pairs)); diff != "" {
		t.Errorf("PackageDeltas mismatch (-want +got):\n%s", diff)
	}
}

func TestDiff_AggregatesAreConsistent(t *testing.T) {
	d := compare(t, base, noinline)

	var sizeDelta int64
	ops := ixdiff.OpCount{}
	for _, p := range d.Pairs() {
		sizeDelta += p.SizeDelta
		for op, n := range p.OpDelta {
			ops[op] += n
		}
	}
	if got := d.SizeDelta(); got != sizeDelta {
		t.Errorf("SizeDelta = %d, want pair sum %d", got, sizeDelta)
	}
	for op, n := range ops {
		if n == 0 {
			delete(ops, op)
		}
	}
	if diff := cmp.Diff(ops, d.OpDelta()); diff != "" {
		t.Errorf("OpDelta differs from the pair sum (-want +got):\n%s", diff)
	}

	// Disabling inlining outlines functions, adding CALL instructions.
	if ops := d.OpDelta(); ops["CALL"] <= 0 {
		t.Errorf("OpDelta[CALL] = %d, want positive after -gcflags=-l", ops["CALL"])
	}

	pkgs := d.Packages()
	if len(pkgs) == 0 {
		t.Fatal("Packages is empty")
	}
	hasMain := false
	for _, pd := range pkgs {
		if pd.Name == "main" {
			hasMain = true
			if pd.Changed == 0 && pd.Added == 0 {
				t.Errorf("package main rollup has no changes: %+v", pd)
			}
		}
	}
	if !hasMain {
		t.Errorf("Packages misses main: %v", pkgs)
	}
}

// TestDiff_RelocationOnlyPairsHaveNoSizeChange checks that a pair is
// classified relocation-only only when its size is unchanged, so the
// package rollup (which skips those pairs) plus the relocation-only
// pairs add up to the total size delta.
func TestDiff_RelocationOnlyPairsHaveNoSizeChange(t *testing.T) {
	for _, tt := range []struct {
		name     string
		old, new testbin.Config
		opts     *ixdiff.Options
	}{
		{"noinline", base, noinline, nil},
		{"noinline mask-sp", base, noinline, &ixdiff.Options{MaskSP: true}},
		{"padded", base, padded, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d, err := ixdiff.Compare(open(t, tt.old), open(t, tt.new), tt.opts)
			if err != nil {
				t.Fatalf("Compare: %v", err)
			}
			var relocSize int64
			for _, p := range d.Pairs() {
				if p.State == ixdiff.RelocationOnly {
					if p.SizeDelta != 0 {
						t.Errorf("%s: relocation-only pair has SizeDelta %d", p.Name, p.SizeDelta)
					}
					relocSize += p.SizeDelta
				}
			}
			var pkgSize int64
			for _, pd := range d.Packages() {
				pkgSize += pd.SizeDelta
			}
			if got := pkgSize + relocSize; got != d.SizeDelta() {
				t.Errorf("package sum %d + relocation-only sum %d = %d, want SizeDelta %d",
					pkgSize, relocSize, got, d.SizeDelta())
			}
		})
	}
}

func TestCompare_ArchitectureMismatchErrors(t *testing.T) {
	oldBin := open(t, base)
	newBin := open(t, testbin.Config{GOOS: "linux", GOARCH: "arm64"})
	_, err := ixdiff.Compare(oldBin, newBin, nil)
	if err == nil || !strings.Contains(err.Error(), "old is amd64, new is arm64") {
		t.Errorf("Compare(amd64, arm64) error = %v, want it to name both sides", err)
	}
}

func TestCompare_ArchiveAgainstLinkedBinaryErrors(t *testing.T) {
	archive, err := ixdiff.Open(buildArchive(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = archive.Close() })
	linked := open(t, testbin.Config{GOOS: "linux", GOARCH: archive.Arch()})

	for _, tt := range []struct {
		name     string
		old, new *ixdiff.Binary
	}{
		{"archive vs linked", archive, linked},
		{"linked vs archive", linked, archive},
	} {
		_, err := ixdiff.Compare(tt.old, tt.new, nil)
		if err == nil || !strings.Contains(err.Error(), "archive") {
			t.Errorf("%s: Compare error = %v, want a layout mismatch error", tt.name, err)
		}
	}
}

// buildArchive compiles a single-file package into a Go compile
// archive; archives have pseudo-addresses instead of a memory layout.
func buildArchive(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skipf("go tool not available: %v", err)
	}
	dir := t.TempDir()
	write := func(name, data string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o666); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module p\n\ngo 1.26\n")
	write("p.go", `package p

func Add(a, b int) int { return a + b }

func Greet(name string) string { return "hello " + name }
`)
	out := filepath.Join(dir, "p.a")
	cmd := exec.Command("go", "build", "-o", out, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, output)
	}
	return out
}

func TestBinary_GoArchiveHasNoPadding(t *testing.T) {
	bin, err := ixdiff.Open(buildArchive(t))
	if err != nil {
		t.Fatal(err)
	}
	defer bin.Close()

	if pad := bin.Padding(); pad != (ixdiff.Padding{}) {
		t.Errorf("Padding = %+v, want zero for an archive", pad)
	}
	funcs := bin.Funcs()
	if len(funcs) == 0 {
		t.Fatal("no functions in archive")
	}
	for i := 1; i < len(funcs); i++ {
		if funcs[i].Addr < funcs[i-1].Addr {
			t.Fatalf("archive Funcs not in address order at %d", i)
		}
	}
	if _, ok := bin.Func("p.Add"); !ok {
		t.Error("Func(p.Add) not found in archive")
	}
}

// TestBinary_DecodingAfterCloseErrors checks that decoding through a
// closed Binary returns an error instead of reading the released
// mapping.
func TestBinary_DecodingAfterCloseErrors(t *testing.T) {
	oldBin, newBin := open(t, base), open(t, noinline)
	d, err := ixdiff.Compare(oldBin, newBin, nil)
	if err != nil {
		t.Fatalf("Compare: %v", err)
	}
	i := slices.IndexFunc(d.Pairs(), func(p ixdiff.Pair) bool { return p.State == ixdiff.Added })
	if i < 0 {
		t.Fatal("no added pair")
	}
	added := d.Pairs()[i]
	if err := newBin.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if _, err := d.Lines(added); !errors.Is(err, objfile.ErrClosed) {
		t.Errorf("Lines(%s) after Close = %v, want objfile.ErrClosed", added.Name, err)
	}
	if _, err := added.New.Text(); !errors.Is(err, objfile.ErrClosed) {
		t.Errorf("Text(%s) after Close = %v, want objfile.ErrClosed", added.Name, err)
	}
	if _, err := added.New.Stats(); !errors.Is(err, objfile.ErrClosed) {
		t.Errorf("Stats(%s) after Close = %v, want objfile.ErrClosed", added.Name, err)
	}
	if _, err := ixdiff.Compare(oldBin, newBin, nil); !errors.Is(err, objfile.ErrClosed) {
		t.Errorf("Compare with a closed binary = %v, want objfile.ErrClosed", err)
	}
}

// TestDiff_LinesRejectsForeignPairs checks that Lines reports pairs
// that did not come from the Diff instead of misreading them.
func TestDiff_LinesRejectsForeignPairs(t *testing.T) {
	d := compare(t, base, noinline)
	for _, p := range []ixdiff.Pair{
		{Name: "main.nope", State: ixdiff.Changed},
		{Name: "main.nope", State: ixdiff.Added},
		{Name: "main.nope", State: ixdiff.Removed},
	} {
		if lines, err := d.Lines(p); err == nil {
			t.Errorf("Lines(%v pair without sides) = %d lines, nil error; want error", p.State, len(lines))
		}
	}

	other := compare(t, base, noinline)
	i := slices.IndexFunc(other.Pairs(), func(p ixdiff.Pair) bool { return p.State == ixdiff.Added })
	if i < 0 {
		t.Fatal("no added pair")
	}
	if _, err := d.Lines(other.Pairs()[i]); err == nil {
		t.Error("Lines(added pair of another Diff): want error")
	}
}
