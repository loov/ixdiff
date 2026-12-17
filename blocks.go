package main

import (
	"fmt"
	"io"
	"slices"
	"strconv"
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
	start int // index of the first instruction in the function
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
		if len(cur.lines) == 0 {
			cur.start = i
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

// blockGap holds the unmatched blocks between two blocks that kept
// their place.
type blockGap struct {
	old, new []block
}

// matchBlocks pairs identical blocks across the two sides. Blocks on
// a longest in-order run of identical blocks stay in place; match maps
// each old block to its new index, or -1 when unmatched. A block that
// left the run but has an identical unmatched counterpart moved; the
// remaining blocks are returned per gap between in-place blocks.
func matchBlocks(old, new []block) (match []int, moves []blockMove, gaps []blockGap) {
	keys := func(bs []block) []string {
		out := make([]string, len(bs))
		for i, b := range bs {
			out[i] = b.content()
		}
		return out
	}

	// A minimal edit script over block contents is the in-order run;
	// unlike pairing equal contents first-to-first, it keeps duplicate
	// blocks in order. Its ties put deletions first, so of two swapped
	// blocks the later one in new order moved.
	type span struct{ old, new []int }
	var spans []span
	var cur span
	match = make([]int, len(old))
	oi, ni := 0, 0
	for _, e := range fndiff.Diff(keys(old), keys(new)) {
		switch e.Op {
		case fndiff.OpDelete:
			match[oi] = -1
			cur.old = append(cur.old, oi)
			oi++
		case fndiff.OpInsert:
			cur.new = append(cur.new, ni)
			ni++
		default:
			match[oi] = ni
			oi, ni = oi+1, ni+1
			if len(cur.old)+len(cur.new) > 0 {
				spans = append(spans, cur)
				cur = span{}
			}
		}
	}
	if len(cur.old)+len(cur.new) > 0 {
		spans = append(spans, cur)
	}

	deleted := map[string][]int{}
	for _, s := range spans {
		for _, i := range s.old {
			key := old[i].content()
			deleted[key] = append(deleted[key], i)
		}
	}
	moved := make([]bool, len(new))
	for _, s := range spans {
		for _, j := range s.new {
			key := new[j].content()
			c := deleted[key]
			if len(c) == 0 {
				continue
			}
			deleted[key] = c[1:]
			match[c[0]], moved[j] = j, true
			moves = append(moves, blockMove{
				oldAddr: old[c[0]].addrs[0],
				newAddr: new[j].addrs[0],
				insts:   len(new[j].lines),
			})
		}
	}

	for _, s := range spans {
		var g blockGap
		for _, i := range s.old {
			if match[i] < 0 {
				g.old = append(g.old, old[i])
			}
		}
		for _, j := range s.new {
			if !moved[j] {
				g.new = append(g.new, new[j])
			}
		}
		if len(g.old)+len(g.new) > 0 {
			gaps = append(gaps, g)
		}
	}
	return match, moves, gaps
}

// joinBlocks concatenates blocks, returning their lines, addresses and
// instruction indices.
func joinBlocks(bs []block) (lines []string, addrs []uint64, index []int) {
	for _, b := range bs {
		lines = append(lines, b.lines...)
		addrs = append(addrs, b.addrs...)
		for k := range b.lines {
			index = append(index, b.start+k)
		}
	}
	return lines, addrs, index
}

// diffBlocks block-matches two normalized functions.
//
// Branch labels are named only after matching: a linear alignment
// cannot pair a block that moved, so branches to it would get a
// different label on each side. Blocks are first matched with labels
// masked; the matched blocks, and the equal lines of each gap, then
// say which old instruction became which new one. Labels named from
// that mapping are rendered and the blocks matched again.
func diffBlocks(oldNL, newNL []norm.Line, oldInsts, newInsts []norm.Inst) ([]blockMove, []blockGap) {
	oldLeaders, oldEnds, oldAddrs := targetSet(oldNL), blockEnds(oldNL, oldInsts), norm.Addrs(oldInsts)
	newLeaders, newEnds, newAddrs := targetSet(newNL), blockEnds(newNL, newInsts), norm.Addrs(newInsts)
	split := func(oldLines, newLines []string) ([]block, []block) {
		return splitBlocks(oldLines, oldAddrs, oldLeaders, oldEnds),
			splitBlocks(newLines, newAddrs, newLeaders, newEnds)
	}

	masked := func(int) string { return "L?" }
	oldBlocks, newBlocks := split(norm.Render(oldNL, masked), norm.Render(newNL, masked))
	match, _, gaps := matchBlocks(oldBlocks, newBlocks)

	oldToNew := make([]int, len(oldNL))
	for i := range oldToNew {
		oldToNew[i] = -1
	}
	for i, j := range match {
		if j < 0 {
			continue
		}
		for k := range oldBlocks[i].lines {
			oldToNew[oldBlocks[i].start+k] = newBlocks[j].start + k
		}
	}
	for _, g := range gaps {
		oldLines, _, oldIndex := joinBlocks(g.old)
		newLines, _, newIndex := joinBlocks(g.new)
		oi, ni := 0, 0
		for _, e := range fndiff.Diff(oldLines, newLines) {
			switch e.Op {
			case fndiff.OpDelete:
				oi++
			case fndiff.OpInsert:
				ni++
			default:
				oldToNew[oldIndex[oi]] = newIndex[ni]
				oi, ni = oi+1, ni+1
			}
		}
	}

	_, moves, gaps := matchBlocks(split(renderLabels(oldNL, newNL, oldToNew)))
	return moves, gaps
}

// renderLabels renders both sides with matching labels for targets
// paired by oldToNew. New-side targets are numbered in instruction
// order; an old target takes the number of the new target it maps to,
// and the rest continue the numbering in old order.
func renderLabels(oldNL, newNL []norm.Line, oldToNew []int) (oldLines, newLines []string) {
	newTargets := norm.Targets(newNL)
	next := len(newTargets)
	number := map[int]int{}
	for _, t := range norm.Targets(oldNL) {
		if i, ok := slices.BinarySearch(newTargets, oldToNew[t]); ok {
			number[t] = i + 1
			continue
		}
		next++
		number[t] = next
	}
	oldLabel := func(t int) string { return "L" + strconv.Itoa(number[t]) }
	return norm.Render(oldNL, oldLabel), norm.Render(newNL, norm.TargetOrderLabels(newNL))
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
	moves, gaps := diffBlocks(oldNL, newNL, oldInsts, newInsts)

	writeDiffHeader(w, p)
	for _, m := range moves {
		fmt.Fprintf(w, "block of %d unchanged insts moved: %x -> %x\n", m.insts, m.oldAddr, m.newAddr)
	}
	if len(gaps) == 0 && len(moves) == 0 {
		fmt.Fprintf(w, "all blocks match\n")
	}
	// Each gap is diffed on its own, so distant changes never pair up
	// or share a hunk.
	for _, g := range gaps {
		oldLines, oldAddrs, _ := joinBlocks(g.old)
		newLines, newAddrs, _ := joinBlocks(g.new)
		rest := resolveLines(fndiff.Diff(oldLines, newLines), oldAddrs, newAddrs)
		if c.sideBy {
			writeHunksSide(w, rest, c.pal)
		} else {
			writeHunks(w, rest, c.pal)
		}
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
