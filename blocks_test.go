package main

import (
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/loov/ixdiff/internal/norm"
)

func mkBlock(addr uint64, lines ...string) block {
	b := block{lines: lines}
	for i := range lines {
		b.addrs = append(b.addrs, addr+uint64(4*i))
	}
	return b
}

func TestSplitBlocks_CutsAtLeadersAndTransfers(t *testing.T) {
	lines := []string{"CMP R0, R1", "BEQ L1", "MOV $1, R0", "JMP L2", "MOV $2, R0", "RET"}
	addrs := []uint64{0x100, 0x104, 0x108, 0x10c, 0x110, 0x114}
	// index 4 is a branch target (L1); BEQ, JMP, and RET end blocks.
	got := splitBlocks(lines, addrs,
		map[int]bool{0: true, 4: true},
		map[int]bool{1: true, 3: true, 5: true})
	want := []block{
		mkBlock(0x100, "CMP R0, R1", "BEQ L1"),
		mkBlock(0x108, "MOV $1, R0", "JMP L2"),
		mkBlock(0x110, "MOV $2, R0", "RET"),
	}
	for i := range want {
		want[i].start = 2 * i
	}
	if diff := cmp.Diff(want, got, cmp.AllowUnexported(block{})); diff != "" {
		t.Errorf("splitBlocks mismatch (-want +got):\n%s", diff)
	}
}

// TestBlockEnds_UsesRenderedMnemonic checks that terminators are
// recognized by the rendered text, not the raw decoder Op: riscv64
// returns decode as JALR but render as RET, and wasm ops are lowercase.
func TestBlockEnds_UsesRenderedMnemonic(t *testing.T) {
	nl := []norm.Line{
		{Text: "ADD X10, X11", Target: -1},
		{Text: "BEQ X10, X0, \x01", Target: 3}, // conditional with label target
		{Text: "RET", Target: -1},              // riscv64 return, raw Op JALR
		{Text: "i32.const 1", Target: -1},
		{Text: "return", Target: -1},    // wasm return
		{Text: "INT $0x80", Target: -1}, // 386 syscall, returns
		{Text: "INT $0x3", Target: -1},  // breakpoint trap
	}
	insts := []norm.Inst{
		{Op: "ADD", Text: "ADD X10, X11"},
		{Op: "BEQ", Text: "BEQ X10, X0, 2(PC)"},
		{Op: "JALR", Text: "RET"},
		{Op: "i32.const", Text: "i32.const 1"},
		{Op: "return", Text: "return"},
		{Op: "INT", Text: "INT $0x80"},
		{Op: "INT", Text: "INT $0x3"},
	}
	got := blockEnds(nl, insts)
	want := map[int]bool{1: true, 2: true, 4: true, 6: true}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("blockEnds mismatch (-want +got):\n%s", diff)
	}
}

func TestMatchBlocks_ReportsMovesAndLeftovers(t *testing.T) {
	a := mkBlock(0x100, "alpha", "JMP L1")
	b := mkBlock(0x108, "beta", "RET")
	c := mkBlock(0x110, "gamma", "RET")

	// New side swaps beta behind gamma and replaces alpha's body.
	aChanged := mkBlock(0x200, "ALPHA", "JMP L1")
	cNew := mkBlock(0x208, "gamma", "RET")
	bNew := mkBlock(0x210, "beta", "RET")

	_, moves, gaps := matchBlocks(
		[]block{a, b, c},
		[]block{aChanged, cNew, bNew},
	)

	wantMoves := []blockMove{{oldAddr: 0x108, newAddr: 0x210, insts: 2}}
	if diff := cmp.Diff(wantMoves, moves, cmp.AllowUnexported(blockMove{})); diff != "" {
		t.Errorf("moves mismatch (-want +got):\n%s", diff)
	}
	wantGaps := []blockGap{{old: []block{a}, new: []block{aChanged}}}
	if diff := cmp.Diff(wantGaps, gaps, cmp.AllowUnexported(blockGap{}, block{})); diff != "" {
		t.Errorf("gaps mismatch (-want +got):\n%s", diff)
	}
}

func TestMatchBlocks_OneBlockMovedToFrontReportsOneMove(t *testing.T) {
	a := mkBlock(0x100, "alpha", "RET")
	b := mkBlock(0x108, "beta", "RET")
	c := mkBlock(0x110, "gamma", "RET")
	d := mkBlock(0x118, "delta", "RET")

	_, moves, _ := matchBlocks(
		[]block{a, b, c, d},
		[]block{
			mkBlock(0x200, "delta", "RET"),
			mkBlock(0x208, "alpha", "RET"),
			mkBlock(0x210, "beta", "RET"),
			mkBlock(0x218, "gamma", "RET"),
		},
	)

	want := []blockMove{{oldAddr: 0x118, newAddr: 0x200, insts: 2}}
	if diff := cmp.Diff(want, moves, cmp.AllowUnexported(blockMove{})); diff != "" {
		t.Errorf("moves mismatch (-want +got):\n%s", diff)
	}
}

// TestMatchBlocks_DuplicateBlocksPairInOrder checks that a removed
// copy of a repeated block is reported as removed, not as the other
// copy moving.
func TestMatchBlocks_DuplicateBlocksPairInOrder(t *testing.T) {
	const panicCall = "CALL runtime.panicIndex(SB)"
	firstPanic := mkBlock(0x100, panicCall)
	_, moves, gaps := matchBlocks(
		[]block{firstPanic, mkBlock(0x104, "alpha", "RET"), mkBlock(0x10c, panicCall)},
		[]block{mkBlock(0x200, "alpha", "RET"), mkBlock(0x208, panicCall)},
	)
	if len(moves) != 0 {
		t.Errorf("moves = %+v, want none", moves)
	}
	wantGaps := []blockGap{{old: []block{firstPanic}}}
	if diff := cmp.Diff(wantGaps, gaps, cmp.AllowUnexported(blockGap{}, block{})); diff != "" {
		t.Errorf("gaps mismatch (-want +got):\n%s", diff)
	}
}

// TestMatchBlocks_GapsSplitAtInPlaceBlocks checks that changes on
// either side of an unchanged block are diffed separately.
func TestMatchBlocks_GapsSplitAtInPlaceBlocks(t *testing.T) {
	a, aNew := mkBlock(0x100, "alpha", "RET"), mkBlock(0x200, "ALPHA", "RET")
	b := mkBlock(0x108, "beta", "RET")
	c, cNew := mkBlock(0x110, "gamma", "RET"), mkBlock(0x210, "GAMMA", "RET")
	_, _, gaps := matchBlocks([]block{a, b, c}, []block{aNew, mkBlock(0x208, "beta", "RET"), cNew})
	want := []blockGap{
		{old: []block{a}, new: []block{aNew}},
		{old: []block{c}, new: []block{cNew}},
	}
	if diff := cmp.Diff(want, gaps, cmp.AllowUnexported(blockGap{}, block{})); diff != "" {
		t.Errorf("gaps mismatch (-want +got):\n%s", diff)
	}
}

func TestMatchBlocks_IdenticalSidesNoOutput(t *testing.T) {
	a := mkBlock(0x100, "alpha", "RET")
	b := mkBlock(0x108, "beta", "RET")
	_, moves, gaps := matchBlocks([]block{a, b}, []block{a, b})
	if len(moves) != 0 || len(gaps) != 0 {
		t.Errorf("identical sides produced output: moves=%v gaps=%v", moves, gaps)
	}
}

// mkFunc builds a normalized function at addr; targets maps an
// instruction index to its branch target, whose label slot is \x01.
func mkFunc(addr uint64, targets map[int]int, texts ...string) ([]norm.Line, []norm.Inst) {
	var nl []norm.Line
	var insts []norm.Inst
	for i, text := range texts {
		target, ok := targets[i]
		if !ok {
			target = -1
		}
		nl = append(nl, norm.Line{Text: text, Target: target})
		insts = append(insts, norm.Inst{Addr: addr + uint64(4*i), Text: text})
	}
	return nl, insts
}

// TestDiffBlocks_MovedBranchTargetMatches checks that a moved loop,
// and the unchanged branches into it, match even though no linear
// alignment pairs the loop.
func TestDiffBlocks_MovedBranchTargetMatches(t *testing.T) {
	oldNL, oldInsts := mkFunc(0x100, map[int]int{1: 6, 7: 6},
		"CMP", "JLT \x01", "MOV $1", "RET", "MOV $3", "RET", "INC", "JLT \x01", "RET")
	newNL, newInsts := mkFunc(0x200, map[int]int{1: 2, 3: 2},
		"CMP", "JLT \x01", "INC", "JLT \x01", "RET", "MOV $1", "RET", "MOV $3", "RET")

	moves, gaps := diffBlocks(oldNL, newNL, oldInsts, newInsts)
	if len(gaps) != 0 {
		t.Errorf("gaps = %+v, want none", gaps)
	}
	// The loop and its exit stay in the in-order run; the two return
	// blocks moved behind them.
	want := []blockMove{
		{oldAddr: 0x108, newAddr: 0x214, insts: 2},
		{oldAddr: 0x110, newAddr: 0x21c, insts: 2},
	}
	if diff := cmp.Diff(want, moves, cmp.AllowUnexported(blockMove{})); diff != "" {
		t.Errorf("moves mismatch (-want +got):\n%s", diff)
	}
}

// TestDiffBlocks_RetargetedBranchDiffs checks that a branch whose
// target changed still shows as changed.
func TestDiffBlocks_RetargetedBranchDiffs(t *testing.T) {
	oldNL, oldInsts := mkFunc(0x100, map[int]int{1: 2},
		"CMP", "JLT \x01", "MOV $1", "RET", "MOV $3", "RET")
	newNL, newInsts := mkFunc(0x200, map[int]int{1: 4},
		"CMP", "JLT \x01", "MOV $1", "RET", "MOV $3", "RET")

	moves, gaps := diffBlocks(oldNL, newNL, oldInsts, newInsts)
	if len(moves) != 0 || len(gaps) != 1 {
		t.Fatalf("moves=%+v gaps=%+v, want one gap", moves, gaps)
	}
	if diff := cmp.Diff([]string{"CMP", "JLT L2"}, gaps[0].old[0].lines); diff != "" {
		t.Errorf("old branch mismatch (-want +got):\n%s", diff)
	}
}
