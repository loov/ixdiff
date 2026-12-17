package main

import (
	"slices"
	"testing"

	"github.com/loov/disasm/objfile"
	"github.com/loov/ixdiff/internal/fndiff"
	"github.com/loov/ixdiff/internal/norm"
	"github.com/loov/ixdiff/internal/testbin"
)

// TestRelocOnly_NeverContradictsFullAnalysis is the safety property of
// the fast triage: whenever RelocOnly claims a pair is relocation-only
// noise, the full normalize-and-align path must agree. The reverse —
// the fast path failing to recognize noise — is only a missed speedup
// and is allowed. This harness caught the zero-displacement <lo>
// masking bug.
func TestRelocOnly_NeverContradictsFullAnalysis(t *testing.T) {
	// Only arches with a RelocOnly fast path (see the switch in
	// internal/norm/reloc.go). s390x, ppc64, and ppc64le have none,
	// so running them here would assert nothing.
	for _, arch := range []string{"amd64", "arm64", "arm", "riscv64", "loong64", "386"} {
		for _, variant := range []testbin.Config{
			{GOOS: "linux", GOARCH: arch, GCFlags: "-l"},
			{GOOS: "linux", GOARCH: arch, Tags: "pad"},
		} {
			t.Run(arch+"/"+variant.GCFlags+variant.Tags, func(t *testing.T) {
				base := openFixture(t, testbin.Config{GOOS: "linux", GOARCH: arch})
				other := openFixture(t, variant)
				if fired := checkTriageEquivalence(t, base, other); fired == 0 {
					t.Error("fast path never fired, harness is vacuous for this arch")
				}
			})
		}
	}
}

// TestWasm_PadShiftIsPureNoise verifies wasm normalization over the
// whole binary: a padding function shifts every function index, type
// index, PC constant, and data offset, so every byte-changed pair must
// normalize back to identical lines. Any pair that does not means an
// unstable operand kind leaked through.
func TestWasm_PadShiftIsPureNoise(t *testing.T) {
	oldBin := openFixture(t, testbin.Config{GOOS: "wasip1", GOARCH: "wasm"})
	newBin := openFixture(t, testbin.Config{GOOS: "wasip1", GOARCH: "wasm", Tags: "pad"})
	changed, noisy := 0, 0
	for _, p := range fndiff.Compare(oldBin, newBin) {
		if p.State != fndiff.StateChanged {
			continue
		}
		changed++
		oldLines, newLines := normalizePair(t, oldBin, newBin, p)
		if slices.Equal(oldLines, newLines) {
			noisy++
			continue
		}
		reportLineDiff(t, p.Name+": normalized lines differ", oldLines, newLines)
	}
	if changed == 0 {
		t.Fatal("padding did not change any pair, test would be vacuous")
	}
	t.Logf("%d changed pairs, %d pure noise", changed, noisy)
}

// checkTriageEquivalence verifies the property over every changed pair
// of two binaries and returns how often the fast path fired.
func checkTriageEquivalence(t *testing.T, oldBin, newBin *objfile.Binary) int {
	t.Helper()
	fast, contradictions := 0, 0
	for _, p := range fndiff.Compare(oldBin, newBin) {
		if p.State != fndiff.StateChanged {
			continue
		}
		if !norm.RelocOnly(oldBin.Arch, p.Old.Code(), p.New.Code(),
			p.Old.Addr, p.New.Addr, oldBin.Lookup, newBin.Lookup, oldBin.DataSym, newBin.DataSym) {
			continue
		}
		fast++

		oldLines, newLines := normalizePair(t, oldBin, newBin, p)
		if !slices.Equal(oldLines, newLines) {
			contradictions++
			reportLineDiff(t, p.Name+": fast path claims noise, full path disagrees", oldLines, newLines)
		}
	}
	t.Logf("fast path fired on %d changed pairs, %d contradictions", fast, contradictions)
	return fast
}

// openFixture builds and opens a fixture binary, closing it when the
// test ends.
func openFixture(t *testing.T, cfg testbin.Config) *objfile.Binary {
	t.Helper()
	bin, err := objfile.Open(testbin.Build(t, cfg))
	if err != nil {
		t.Fatalf("open %s/%s %s: %v", cfg.GOOS, cfg.GOARCH, cfg.Tags, err)
	}
	t.Cleanup(func() { bin.Close() })
	return bin
}

// normalizePair disassembles both sides of p and normalizes them with
// the options ixdiff.Compare uses (without --mask-sp), label-aligned.
func normalizePair(t *testing.T, oldBin, newBin *objfile.Binary, p *fndiff.Pair) (oldLines, newLines []string) {
	t.Helper()
	oldInsts, err := oldBin.Disassemble(p.Old)
	if err != nil {
		t.Fatalf("Disassemble old %s: %v", p.Name, err)
	}
	newInsts, err := newBin.Disassemble(p.New)
	if err != nil {
		t.Fatalf("Disassemble new %s: %v", p.Name, err)
	}
	opts := norm.Options{Arch: oldBin.Arch}
	return fndiff.AlignLabels(
		norm.NormalizeLines(p.Old.Name, oldInsts, opts.For(oldBin)),
		norm.NormalizeLines(p.New.Name, newInsts, opts.For(newBin)))
}

// reportLineDiff reports the first differing line between two
// normalized listings, tolerating different line counts: equal byte
// length does not imply equal instruction count.
func reportLineDiff(t *testing.T, msg string, oldLines, newLines []string) {
	t.Helper()
	for i := range min(len(oldLines), len(newLines)) {
		if oldLines[i] != newLines[i] {
			t.Errorf("%s at line %d:\n  old %q\n  new %q", msg, i, oldLines[i], newLines[i])
			return
		}
	}
	t.Errorf("%s: line counts differ (old %d, new %d)", msg, len(oldLines), len(newLines))
}
