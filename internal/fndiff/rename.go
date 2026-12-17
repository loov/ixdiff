package fndiff

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"github.com/loov/disasm/objfile"
)

// renumbered matches the compiler-generated numbers that shift when
// unrelated closures are added or removed: closures (F.func1), nested
// closures (F.func1.2), go and defer wrappers, and range-over-func
// loop bodies (F-range1).
var renumbered = regexp.MustCompile(`(\.func|\.gowrap|\.deferwrap|-range|\.)\d+\b`)

// canonicalName strips the parts of a symbol name that the compiler
// renumbers or respecializes: closure numbering and generic type
// arguments. Two symbols with equal canonical names are candidate
// renames of each other.
func canonicalName(name string) string {
	name = stripTypeArgs(name)
	// Only the part after the package path is compiler-generated; path
	// elements such as go1.21 must stay.
	start := strings.LastIndexByte(name, '/') + 1
	return name[:start] + renumbered.ReplaceAllString(name[start:], "$1")
}

// stripTypeArgs removes the bracketed type arguments of generic
// symbols, keeping what follows them, as in
// main.(*S[go.shape.int]).Has.func1. Brackets nest within shapes such
// as go.shape.map[string][]int.
func stripTypeArgs(name string) string {
	if strings.IndexByte(name, '[') < 0 {
		return name
	}
	var b strings.Builder
	depth := 0
	for _, r := range name {
		switch {
		case r == '[':
			depth++
		case r == ']' && depth > 0:
			depth--
		case depth == 0:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// maxRenameCandidates bounds the body-similarity search within one
// package; beyond this the quadratic candidate scan is skipped for
// that package and only canonical-name matches are paired there.
const maxRenameCandidates = 40000

// Package returns the package path of a symbol name: the text up to
// the first dot after the last slash, ignoring type arguments.
func Package(name string) string {
	if i := strings.IndexByte(name, '['); i >= 0 {
		name = name[:i]
	}
	start := strings.LastIndexByte(name, '/') + 1
	if i := strings.IndexByte(name[start:], '.'); i >= 0 {
		return name[:start+i]
	}
	return name
}

// MatchRenames pairs added functions with removed ones that are
// likely renames and replaces the two single-sided pairs with one
// changed pair whose RenamedFrom records the old name.
//
// Two passes: added and removed functions whose canonical names match
// uniquely are paired first. The remaining candidates of the same
// package are then scored by similar, which returns how alike two
// bodies are, higher meaning more alike and 0 meaning no match. Pairs
// are taken best score first, ties broken by name. similar may be nil
// to skip the second pass.
//
// Renames only pair functions that Compare left single-sided. When
// closures are renumbered so that an old and a new closure share a
// name, Compare already paired them by name, even if their bodies are
// unrelated.
func MatchRenames(pairs []*Pair, similar func(old, new *objfile.Func) int) []*Pair {
	var added, removed []*Pair
	for _, p := range pairs {
		switch p.State {
		case StateAdded:
			added = append(added, p)
		case StateRemoved:
			removed = append(removed, p)
		}
	}
	if len(added) == 0 || len(removed) == 0 {
		return pairs
	}

	// uniqueByCanon maps a canonical name to its pair only when the
	// name is unambiguous on that side.
	uniqueByCanon := func(side []*Pair) map[string]*Pair {
		count := map[string]int{}
		for _, p := range side {
			count[canonicalName(p.Name)]++
		}
		unique := map[string]*Pair{}
		for _, p := range side {
			if c := canonicalName(p.Name); count[c] == 1 {
				unique[c] = p
			}
		}
		return unique
	}

	matched := map[*Pair]*Pair{} // removed -> added
	taken := map[*Pair]bool{}
	addedByCanon := uniqueByCanon(added)
	for canon, rem := range uniqueByCanon(removed) {
		if add, ok := addedByCanon[canon]; ok && canon != "" {
			matched[rem] = add
			taken[add] = true
		}
	}

	if similar != nil {
		matchSimilar(removed, added, matched, taken, similar)
	}
	if len(matched) == 0 {
		return pairs
	}

	renamed := map[*Pair]*Pair{} // added -> merged replacement
	for rem, add := range matched {
		renamed[add] = &Pair{
			Name:        add.Name,
			RenamedFrom: rem.Name,
			State:       StateChanged,
			Old:         rem.Old,
			New:         add.New,
		}
	}
	out := make([]*Pair, 0, len(pairs)-len(matched))
	for _, p := range pairs {
		if _, ok := matched[p]; ok {
			continue // removed side is folded into the merged pair
		}
		if merged, ok := renamed[p]; ok {
			out = append(out, merged)
			continue
		}
		out = append(out, p)
	}
	return out
}

// matchSimilar pairs the still unmatched removed and added functions
// of each package by descending similarity score, recording the
// matches in matched and taken.
//
// Greedy best-first matching is not an optimal assignment, but a
// conflict needs one function to be similar to several others.
func matchSimilar(removed, added []*Pair, matched map[*Pair]*Pair, taken map[*Pair]bool, similar func(old, new *objfile.Func) int) {
	type bucket struct{ removed, added []*Pair }
	buckets := map[string]*bucket{}
	at := func(name string) *bucket {
		pkg := Package(name)
		b, ok := buckets[pkg]
		if !ok {
			b = &bucket{}
			buckets[pkg] = b
		}
		return b
	}
	for _, rem := range removed {
		if _, ok := matched[rem]; !ok {
			b := at(rem.Name)
			b.removed = append(b.removed, rem)
		}
	}
	for _, add := range added {
		if !taken[add] {
			b := at(add.Name)
			b.added = append(b.added, add)
		}
	}

	type candidate struct {
		rem, add *Pair
		score    int
	}
	var candidates []candidate
	for _, b := range buckets {
		if len(b.removed)*len(b.added) > maxRenameCandidates {
			continue
		}
		for _, rem := range b.removed {
			for _, add := range b.added {
				if score := similar(rem.Old, add.New); score > 0 {
					candidates = append(candidates, candidate{rem, add, score})
				}
			}
		}
	}
	slices.SortFunc(candidates, func(x, y candidate) int {
		return cmp.Or(
			cmp.Compare(y.score, x.score),
			cmp.Compare(x.rem.Name, y.rem.Name),
			cmp.Compare(x.add.Name, y.add.Name))
	})
	for _, c := range candidates {
		if _, ok := matched[c.rem]; ok || taken[c.add] {
			continue
		}
		matched[c.rem] = c.add
		taken[c.add] = true
	}
}
