package fndiff

import (
	"slices"
	"strconv"

	"github.com/loov/ixdiff/internal/norm"
)

// AlignLabels renders both sides of a changed function with branch
// labels derived from an instruction alignment, so that a branch whose
// target is structurally unchanged gets the same label on both sides
// no matter how many instructions were inserted or removed elsewhere.
//
// It first aligns the two sides with all labels masked, then names
// aligned target pairs identically (numbered in new-side order) and
// falls back to fresh per-side numbers for targets that do not align —
// those branches genuinely changed and should diff.
func AlignLabels(old, new []norm.Line) (oldLines, newLines []string) {
	masked := func(int) string { return "L?" }
	align := Diff(norm.Render(old, masked), norm.Render(new, masked))

	// oldToNew maps aligned instruction indices via the equal lines;
	// -1 marks an old instruction with no counterpart.
	oldToNew := make([]int, len(old))
	oi, ni := 0, 0
	for _, e := range align {
		switch e.Op {
		case OpDelete:
			oldToNew[oi] = -1
			oi++
		case OpInsert:
			ni++
		default:
			oldToNew[oi] = ni
			oi, ni = oi+1, ni+1
		}
	}

	// New-side targets are numbered in address order; old-side targets
	// inherit the number of the new target they align to, and the rest
	// continue the numbering in old order.
	newTargets := norm.Targets(new)
	next := len(newTargets)
	oldNumber := make(map[int]int)
	for _, t := range norm.Targets(old) {
		if i, ok := slices.BinarySearch(newTargets, oldToNew[t]); ok {
			oldNumber[t] = i + 1
			continue
		}
		next++
		oldNumber[t] = next
	}

	oldLabel := func(target int) string { return "L" + strconv.Itoa(oldNumber[target]) }
	return norm.Render(old, oldLabel), norm.Render(new, norm.TargetOrderLabels(new))
}
