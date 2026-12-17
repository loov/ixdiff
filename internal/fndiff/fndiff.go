// Package fndiff pairs the functions of two binaries and classifies
// how each pair differs, cheaply enough to handle very large binaries:
// only functions whose raw bytes differ are ever disassembled.
package fndiff

import (
	"bytes"
	"cmp"
	"slices"

	"github.com/loov/disasm/objfile"
)

// State classifies how a function differs between two binaries.
type State int

// The possible comparison states. StateUnknown is the invalid zero value.
const (
	StateUnknown State = iota
	StateIdentical
	StateChanged
	StateAdded
	StateRemoved
)

// String returns a short human-readable name of the state.
func (s State) String() string {
	switch s {
	case StateIdentical:
		return "identical"
	case StateChanged:
		return "changed"
	case StateAdded:
		return "added"
	case StateRemoved:
		return "removed"
	default:
		return "unknown"
	}
}

// Pair is one function compared across two binaries. Old is nil for
// added functions and New is nil for removed ones.
type Pair struct {
	Name string
	// RenamedFrom is the old binary's name for this function when the
	// pair was matched as a rename; empty otherwise.
	RenamedFrom string
	State       State
	Old         *objfile.Func
	New         *objfile.Func
}

// SizeDelta returns the change in function size in bytes.
func (p *Pair) SizeDelta() int64 {
	var old, new int64
	if p.Old != nil {
		old = int64(p.Old.Size)
	}
	if p.New != nil {
		new = int64(p.New.Size)
	}
	return new - old
}

// Compare pairs the functions of two binaries by name and triages each
// pair. The result is sorted by name.
//
// Function bodies are compared bytewise; equal bodies are marked
// identical without any disassembly. Identical bytes can still reach
// different targets when the layout changes: a relative call whose
// caller and callee moved by the same delta while another function
// took the callee's place, or an absolute address on a non-PIE
// target. Such changes are not reported.
//
// Names repeat for ABI wrappers; like [objfile.Binary.Func], only the
// lowest-addressed function of a name is compared, so changes in the
// others are not reported.
//
// Pairing is by exact name only. When closures are renumbered, old
// F.func2 is paired with new F.func2 even if they are different
// closures; see [MatchRenames].
func Compare(old, new *objfile.Binary) []*Pair {
	pairs := make([]*Pair, 0, len(new.Funcs))
	seen := make(map[string]bool, len(new.Funcs))
	for i := range new.Funcs {
		nfn := &new.Funcs[i]
		name := nfn.Name
		// Names repeat for ABI wrappers; keep the lowest-addressed like
		// Func does. Funcs is sorted by address.
		if seen[name] {
			continue
		}
		seen[name] = true
		p := &Pair{Name: name, New: nfn}
		if ofn := old.Func(name); ofn != nil {
			p.Old = ofn
			if bytes.Equal(ofn.Code(), nfn.Code()) {
				p.State = StateIdentical
			} else {
				p.State = StateChanged
			}
		} else {
			p.State = StateAdded
		}
		pairs = append(pairs, p)
	}
	for i := range old.Funcs {
		ofn := &old.Funcs[i]
		// seen holds every name in new, so unseen names are removed.
		if !seen[ofn.Name] {
			seen[ofn.Name] = true
			pairs = append(pairs, &Pair{Name: ofn.Name, State: StateRemoved, Old: ofn})
		}
	}
	slices.SortFunc(pairs, func(a, b *Pair) int {
		return cmp.Compare(a.Name, b.Name)
	})
	return pairs
}
