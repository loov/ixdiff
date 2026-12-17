package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/loov/ixdiff/internal/fndiff"
	"github.com/loov/ixdiff/internal/norm"
	"github.com/loov/ixdiff/ixdiff"
)

// A block is a run of instructions entered only at its first line: it
// starts at a branch target or after any branch or unconditional
// control transfer.
//
// wasm has structured control flow: its branches carry no
// instruction target, so its blocks are cut only after return, br,
// br_table and unreachable, and --blocks gains little there.
type block struct {
	lines []string
	addrs []uint64
}

// content returns the block's comparison key.
func (b block) content() string { return strings.Join(b.lines, "\n") }

// unconditional lists the rendered mnemonics after which control never
// falls through, ending a block. It keys on the first word of the
// rendered text rather than the raw decoder Op, because GoSyntax
// normalizes returns and jumps to the same Go assembler names on every
// architecture (riscv64's raw Op is JAL/JALR for calls, jumps, and
// returns alike; arm's return is a raw LDR into PC rendered as RET).
var unconditional = map[string]bool{
	// JMP and RET are the GoSyntax renderings on amd64, 386, arm64,
	// riscv64, loong64, ppc64, and s390x.
	"JMP": true, "RET": true,
	"B":  true, // arm unconditional branch (conditionals render as B.EQ etc.)
	"BR": true, // ppc64 and s390x unconditional branch
	// Traps and inter-function padding. x86's INT is not listed: only
	// the breakpoint INT $0x3 ends a block (see blockEnds), while 386
	// syscalls (INT $0x80) return.
	"UD2": true, "UDF": true, "UNIMP": true,
	"BREAK": true, "EBREAK": true,
	// wasm.
	"return": true, "br": true, "br_table": true, "unreachable": true,
}

// splitBlocks cuts rendered lines into basic blocks. leaders marks
// instruction indices that start a block (branch targets) and ends
// marks instructions after which a block ends (any branch or
// unconditional transfer).
func splitBlocks(lines []string, addrs []uint64, leaders, ends map[int]bool) []block {
	var blocks []block
	var cur block
	flush := func() {
		if len(cur.lines) > 0 {
			blocks = append(blocks, cur)
			cur = block{}
		}
	}
	for i, line := range lines {
		if leaders[i] {
			flush()
		}
		cur.lines = append(cur.lines, line)
		cur.addrs = append(cur.addrs, addrs[i])
		if ends[i] {
			flush()
		}
	}
	flush()
	return blocks
}

// blockEnds marks every instruction that terminates a basic block:
// an intra-function branch (it has a label target), an unconditional
// transfer, or a breakpoint trap.
func blockEnds(nl []norm.Line, insts []norm.Inst) map[int]bool {
	ends := map[int]bool{}
	for i, l := range nl {
		op, _, _ := strings.Cut(insts[i].Text, " ")
		if l.Target >= 0 || unconditional[op] || insts[i].Text == "INT $0x3" {
			ends[i] = true
		}
	}
	return ends
}

// blockMove describes an identical block found at a different position.
type blockMove struct {
	oldAddr, newAddr uint64
	insts            int
}

// matchBlocks pairs identical blocks across the two sides in order.
// It returns notes for blocks that moved, and the concatenated
// leftovers of each side for a conventional diff.
func matchBlocks(old, new []block) (moves []blockMove, restOld, restNew block) {
	byContent := map[string][]int{}
	for i, b := range old {
		key := b.content()
		byContent[key] = append(byContent[key], i)
	}
	matched := make([]int, len(new)) // new index -> old index, -1 unmatched
	usedOld := make([]bool, len(old))
	for i, b := range new {
		matched[i] = -1
		key := b.content()
		for _, oi := range byContent[key] {
			if !usedOld[oi] {
				usedOld[oi] = true
				matched[i] = oi
				break
			}
		}
	}

	// The longest run of matched pairs in ascending old order stays in
	// place; every other matched pair moved. A greedy scan would
	// instead blame every block after one that moved to the front.
	// The run is searched from the end so ties keep the blocks earliest
	// in new order: of two swapped blocks, the later one moved.
	var pairedNew, pairedOld []int
	for i, oi := range matched {
		if oi < 0 {
			restNew.lines = append(restNew.lines, new[i].lines...)
			restNew.addrs = append(restNew.addrs, new[i].addrs...)
			continue
		}
		pairedNew = append(pairedNew, i)
		pairedOld = append(pairedOld, oi)
	}
	n := len(pairedOld)
	reversed := make([]int, n)
	for k, oi := range pairedOld {
		reversed[n-1-k] = -oi
	}
	inPlace := make([]bool, n)
	for _, k := range fndiff.LongestIncreasing(reversed) {
		inPlace[n-1-k] = true
	}
	for k, i := range pairedNew {
		if !inPlace[k] {
			moves = append(moves, blockMove{
				oldAddr: old[pairedOld[k]].addrs[0],
				newAddr: new[i].addrs[0],
				insts:   len(new[i].lines),
			})
		}
	}
	for i, b := range old {
		if !usedOld[i] {
			restOld.lines = append(restOld.lines, b.lines...)
			restOld.addrs = append(restOld.addrs, b.addrs...)
		}
	}
	return moves, restOld, restNew
}

// writeFuncBlocks prints a block-matched diff of a changed function:
// identical blocks that only moved become one-line notes, and only the
// genuinely unmatched instructions are diffed. Useful when the
// compiler reordered basic blocks (e.g. PGO), where a linear diff
// drowns in relocation of unchanged code.
//
// A block that both moved and changed shows as delete plus
// insert; fuzzy block matching would pair those, add it if PGO
// comparisons need it. Measured on a real PGO pair (ixdiff built with
// and without a profile of itself, 2026-07): moved-and-changed blocks
// reduced diff lines by under 1% in 3 of 34 changed functions, so
// fuzzy matching stays unimplemented.
func (c *cmdDiff) writeFuncBlocks(w io.Writer, p ixdiff.Pair) error {
	old, new := c.objOld, c.objNew
	oldName := p.Name
	if p.RenamedFrom != "" {
		oldName = p.RenamedFrom
	}
	oldF, newF := old.Func(oldName), new.Func(p.Name)
	opts := norm.Options{MaskSP: c.maskSP, Arch: old.Arch}

	oldInsts, err := old.Disassemble(oldF)
	if err != nil {
		return fmt.Errorf("disassembling old %s: %w", oldName, err)
	}
	newInsts, err := new.Disassemble(newF)
	if err != nil {
		return fmt.Errorf("disassembling new %s: %w", p.Name, err)
	}
	oldNL := norm.NormalizeLines(oldF.Name, oldInsts, opts.For(old))
	newNL := norm.NormalizeLines(newF.Name, newInsts, opts.For(new))
	oldLines, newLines := fndiff.AlignLabels(oldNL, newNL)

	oldBlocks := splitBlocks(oldLines, norm.Addrs(oldInsts), targetSet(oldNL), blockEnds(oldNL, oldInsts))
	newBlocks := splitBlocks(newLines, norm.Addrs(newInsts), targetSet(newNL), blockEnds(newNL, newInsts))
	moves, restOld, restNew := matchBlocks(oldBlocks, newBlocks)

	writeDiffHeader(w, p)
	for _, m := range moves {
		fmt.Fprintf(w, "block of %d unchanged insts moved: %x -> %x\n", m.insts, m.oldAddr, m.newAddr)
	}
	if len(restOld.lines) == 0 && len(restNew.lines) == 0 {
		if len(moves) == 0 {
			fmt.Fprintf(w, "all blocks match\n")
		}
		return nil
	}
	rest := resolveLines(fndiff.Diff(restOld.lines, restNew.lines), restOld.addrs, restNew.addrs)
	if c.sideBy {
		writeHunksSide(w, rest, c.pal)
	} else {
		writeHunks(w, rest, c.pal)
	}
	return nil
}

// targetSet collects the instruction indices that lead a block: the
// function entry (index 0) and every branch target.
func targetSet(lines []norm.Line) map[int]bool {
	targets := map[int]bool{0: true}
	for _, t := range norm.Targets(lines) {
		targets[t] = true
	}
	return targets
}
