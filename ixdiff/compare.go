package ixdiff

import (
	"context"
	"fmt"
	"runtime"
	"slices"

	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/semaphore"

	"github.com/loov/disasm/objfile"
	"github.com/loov/ixdiff/internal/fndiff"
	"github.com/loov/ixdiff/internal/norm"
)

// State classifies how a function differs between two binaries.
type State int

// The possible comparison states. The zero value is invalid.
const (
	// Identical means the function bytes are equal in both binaries.
	Identical State = iota + 1
	// RelocationOnly means the bytes differ, but only in relocated
	// addresses: the size and the normalized assembly are identical.
	RelocationOnly
	// Changed means the generated code differs.
	Changed
	// Added means the function exists only in the new binary.
	Added
	// Removed means the function exists only in the old binary.
	Removed
)

// String returns a short human-readable name of the state.
func (s State) String() string {
	switch s {
	case Identical:
		return "identical"
	case RelocationOnly:
		return "relocation-only"
	case Changed:
		return "changed"
	case Added:
		return "added"
	case Removed:
		return "removed"
	default:
		return "unknown"
	}
}

// EditOp is the kind of a diff line.
type EditOp int

// The edit kinds. Equal keeps a line, Delete removes a line from the
// old side, Insert adds a line on the new side.
const (
	Equal EditOp = iota
	Delete
	Insert
)

// String returns the name of the edit kind: "equal", "delete" or
// "insert".
func (op EditOp) String() string {
	switch op {
	case Equal:
		return "equal"
	case Delete:
		return "delete"
	case Insert:
		return "insert"
	default:
		return "unknown"
	}
}

// Marker returns the unified-diff prefix of the edit kind: ' ' for
// Equal, '-' for Delete, '+' for Insert, and '?' otherwise.
func (op EditOp) Marker() rune {
	switch op {
	case Equal:
		return ' '
	case Delete:
		return '-'
	case Insert:
		return '+'
	default:
		return '?'
	}
}

// Line is one line of a function diff: an edit with the addresses of
// the instructions it came from, so every line can be cross-referenced
// with objdump or a profiler. OldAddr is zero for inserts and NewAddr
// is zero for deletes.
type Line struct {
	Op               EditOp
	OldAddr, NewAddr uint64
	Text             string
}

// Pair is one function compared across two binaries.
type Pair struct {
	Name string
	// RenamedFrom is the old binary's name for this function when the
	// pair was matched as a rename; empty otherwise.
	RenamedFrom string
	// Old and New are the two sides; Old is nil for added functions
	// and New is nil for removed ones.
	Old, New *Func
	State    State
	// SizeDelta is the change in function size in bytes.
	SizeDelta int64
	// InstDelta is the change in instruction count; zero for identical
	// and relocation-only pairs.
	InstDelta int
	// OpDelta is the per-mnemonic instruction count change; nil for
	// identical and relocation-only pairs.
	OpDelta OpCount
	// SpillDelta is the change in the number of registers moved to or
	// from the stack — spills and reloads, but also stack-passed call
	// arguments and register saves; zero for identical and
	// relocation-only pairs. See [Func.Spills].
	SpillDelta int
	// SlotDelta is the change in the number of 8-byte stack slots
	// touched by those accesses. Unlike SpillDelta it is neutral under
	// pair/vector/scalar lowering conversions: it tracks memory
	// traffic, not register-pressure events. Zero for identical and
	// relocation-only pairs. See [Func.StackSlots].
	SlotDelta int
}

// Options selects optional comparison behavior. The zero value is the
// default comparison.
type Options struct {
	// MaskSP masks stack-pointer displacements. A frame size change
	// shifts every stack offset in a function; masking keeps such a
	// change to a single diff line at the cost of hiding genuine
	// spill-slot changes. A same-size pair that differs only in stack-pointer
	// displacements is then classified [RelocationOnly], with no spill
	// or slot deltas.
	MaskSP bool
}

// Diff is the result of comparing two binaries. It refers to both
// binaries, which must stay open while [Diff.Lines] is used.
type Diff struct {
	old, new *Binary
	norm     norm.Options
	pairs    []Pair
	// lines holds the eagerly computed edit scripts of changed pairs,
	// keyed by pair name.
	lines map[string][]Line
}

// Compare pairs the functions of two binaries and analyzes every
// non-identical pair: renamed functions are matched by body
// similarity, byte differences that are pure relocation noise are
// classified RelocationOnly, and changed pairs get a normalized
// instruction-level edit script. It errors when the binaries target
// different architectures, when only one of them is a Go compile
// archive (which has no memory layout, so its call targets do not
// resolve like the linked binary's), or when code fails to decode.
// Both binaries must stay open while the comparison runs and while the
// returned Diff is used. A nil opts selects
// the defaults.
func Compare(old, new *Binary, opts *Options) (*Diff, error) {
	if opts == nil {
		opts = &Options{}
	}
	for _, b := range []*Binary{old, new} {
		if b.closed.Load() {
			return nil, fmt.Errorf("%s: binary is closed", b.path)
		}
	}
	if old.obj.Arch != new.obj.Arch {
		return nil, fmt.Errorf("architecture mismatch: old is %s, new is %s", old.obj.Arch, new.obj.Arch)
	}
	if old.obj.NoLayout != new.obj.NoLayout {
		return nil, fmt.Errorf("layout mismatch: old is %s, new is %s", layoutKind(old), layoutKind(new))
	}
	nopts := norm.Options{MaskSP: opts.MaskSP, Arch: old.obj.Arch}

	fpairs := fndiff.Compare(old.obj, new.obj)
	fpairs = fndiff.MatchRenames(fpairs, bodySimilar(old, new, nopts))

	var nonIdentical []*fndiff.Pair
	for _, p := range fpairs {
		if p.State != fndiff.StateIdentical {
			nonIdentical = append(nonIdentical, p)
		}
	}
	analyzed, err := analyze(nonIdentical, old, new, runtime.NumCPU(), nopts)
	if err != nil {
		return nil, err
	}
	byPair := make(map[*fndiff.Pair]*analysis, len(analyzed))
	for _, a := range analyzed {
		byPair[a.pair] = a
	}

	d := &Diff{old: old, new: new, norm: nopts, lines: map[string][]Line{}}
	for _, fp := range fpairs {
		p := Pair{
			Name:        fp.Name,
			RenamedFrom: fp.RenamedFrom,
			SizeDelta:   fp.SizeDelta(),
		}
		if fp.Old != nil {
			oldName := fp.Name
			if fp.RenamedFrom != "" {
				oldName = fp.RenamedFrom
			}
			p.Old, _ = old.Func(oldName)
		}
		if fp.New != nil {
			p.New, _ = new.Func(fp.Name)
		}
		switch fp.State {
		case fndiff.StateIdentical:
			p.State = Identical
		case fndiff.StateChanged:
			p.State = Changed
		case fndiff.StateAdded:
			p.State = Added
		case fndiff.StateRemoved:
			p.State = Removed
		default:
			panic(fmt.Sprintf("ixdiff: unexpected fndiff state %v for %s", fp.State, fp.Name))
		}
		if a := byPair[fp]; a != nil {
			if a.noise {
				p.State = RelocationOnly
			} else {
				p.InstDelta = a.instDelta
				p.OpDelta = a.opDelta
				p.SpillDelta = a.spillDelta
				p.SlotDelta = a.slotDelta
				if fp.State == fndiff.StateChanged {
					d.lines[fp.Name] = toLines(fndiff.ResolveLines(a.edits, a.oldAddrs, a.newAddrs))
				}
			}
		}
		d.pairs = append(d.pairs, p)
	}
	return d, nil
}

// layoutKind describes whether b has a memory layout, for errors.
func layoutKind(b *Binary) string {
	if b.obj.NoLayout {
		return "a Go compile archive"
	}
	return "a linked binary"
}

// Pairs returns every compared pair — identical, relocation-only,
// changed, added, and removed — in name order. The returned slice is
// shared and must not be modified.
func (d *Diff) Pairs() []Pair { return d.pairs }

// SizeDelta returns the total function size change in bytes.
func (d *Diff) SizeDelta() int64 { return Summarize(d.pairs).SizeDelta }

// OpDelta returns the aggregated per-mnemonic instruction count
// change, without the entries that cancel out.
func (d *Diff) OpDelta() OpCount { return Summarize(d.pairs).Ops }

// Summary totals a set of pairs.
type Summary struct {
	// Counts is the number of pairs in each state.
	Counts map[State]int
	// SizeDelta, InstDelta, SpillDelta, and SlotDelta sum the pairs'
	// deltas. Identical and relocation-only pairs contribute nothing.
	SizeDelta                        int64
	InstDelta, SpillDelta, SlotDelta int
	// Ops sums the pairs' OpDelta, without the entries that cancel out.
	Ops OpCount
}

// Summarize totals pairs, typically a filtered subset of [Diff.Pairs].
// The maps in the result are never nil.
func Summarize(pairs []Pair) Summary {
	s := Summary{Counts: map[State]int{}, Ops: OpCount{}}
	for _, p := range pairs {
		s.Counts[p.State]++
		s.SizeDelta += p.SizeDelta
		s.InstDelta += p.InstDelta
		s.SpillDelta += p.SpillDelta
		s.SlotDelta += p.SlotDelta
		s.Ops.Add(p.OpDelta)
	}
	s.Ops.Compact()
	return s
}

// Packages returns the changes aggregated by package, as
// [PackageDeltas] of [Diff.Pairs]: ordered by descending |size delta|
// then name, without identical and relocation-only pairs.
func (d *Diff) Packages() []PackageDelta { return PackageDeltas(d.pairs) }

// Lines returns the edit script of a pair, which must be one of
// [Diff.Pairs]: the retained analysis for changed pairs, a full
// all-insert or all-delete listing for added and removed ones, and nil
// for identical and relocation-only pairs. Added and removed listings
// are decoded on demand, so they need the binaries open. The slice
// returned for a changed pair is shared and must not be modified. It
// errors for a pair that does not belong to d.
func (d *Diff) Lines(p Pair) ([]Line, error) {
	switch p.State {
	case Changed:
		lines, ok := d.lines[p.Name]
		if !ok || p.Old == nil || p.Old.bin != d.old {
			return nil, fmt.Errorf("pair %s is not a changed pair of this diff", p.Name)
		}
		return lines, nil
	case Added, Removed:
		return d.listing(p)
	}
	return nil, nil
}

// listing builds an all-insert (added) or all-delete (removed) edit
// script so single-sided functions can render as a full assembly
// listing.
func (d *Diff) listing(p Pair) ([]Line, error) {
	fn, bin, op := p.New, d.new, fndiff.OpInsert
	if p.State == Removed {
		fn, bin, op = p.Old, d.old, fndiff.OpDelete
	}
	if fn == nil || fn.bin != bin {
		return nil, fmt.Errorf("pair %s is not a %v pair of this diff", p.Name, p.State)
	}
	insts, err := bin.disassemble(fn.obj)
	if err != nil {
		return nil, fmt.Errorf("disassembling %s: %w", p.Name, err)
	}
	normalized := norm.Normalize(fn.Name, insts, d.norm.For(bin.obj))
	edits := make([]fndiff.Edit, len(normalized))
	for i, text := range normalized {
		edits[i] = fndiff.Edit{Op: op, Text: text}
	}
	addrs := norm.Addrs(insts)
	if op == fndiff.OpInsert {
		return toLines(fndiff.ResolveLines(edits, nil, addrs)), nil
	}
	return toLines(fndiff.ResolveLines(edits, addrs, nil)), nil
}

// toLines converts resolved fndiff edits into the exported Line form.
func toLines(resolved []fndiff.Line) []Line {
	out := make([]Line, len(resolved))
	for i, l := range resolved {
		out[i] = Line{Op: EditOp(l.Op), OldAddr: l.OldAddr, NewAddr: l.NewAddr, Text: l.Text}
	}
	return out
}

// analysis is the result of disassembling one non-identical pair.
type analysis struct {
	pair  *fndiff.Pair
	edits []fndiff.Edit
	// oldAddrs and newAddrs are the instruction addresses backing the
	// two sides of edits.
	oldAddrs, newAddrs []uint64
	// instDelta is new minus old instruction count.
	instDelta int
	// opDelta is the per-mnemonic count change.
	opDelta OpCount
	// spillDelta is the change in registers moved to or from the
	// stack; slotDelta the change in 8-byte stack slots touched.
	spillDelta, slotDelta int
	// noise reports that the normalized instructions are equal:
	// the byte difference was pure relocation noise.
	noise bool
}

// analyzeBudget bounds the code bytes being disassembled at once.
// Decoding is transient but far larger than the code (wasm expands
// about a thousandfold), so concurrency is limited by bytes in flight
// rather than by function count, or a few huge functions decoded
// together set the peak memory of the whole run.
const analyzeBudget = 512 << 10

// analyze disassembles every non-identical pair, limited to limit-way
// concurrency and analyzeBudget bytes in flight. Changed pairs are
// diffed and, unless they turn out to be relocation noise, get
// instruction, opcode, spill, and slot deltas; added and removed
// functions get the same deltas against an empty side. The first error
// stops the remaining work. The result keeps the input order.
func analyze(pairs []*fndiff.Pair, old, new *Binary, limit int, opts norm.Options) ([]*analysis, error) {
	oldObj, newObj := old.obj, new.obj

	results := make([]*analysis, len(pairs))
	g, ctx := errgroup.WithContext(context.Background())
	g.SetLimit(limit)
	inflight := semaphore.NewWeighted(analyzeBudget)
	for i, p := range pairs {
		if ctx.Err() != nil {
			break
		}
		var size uint64
		if p.Old != nil {
			size += p.Old.Size
		}
		if p.New != nil {
			size += p.New.Size
		}
		weight := int64(min(size, analyzeBudget))
		g.Go(func() error {
			if err := inflight.Acquire(ctx, weight); err != nil {
				return err
			}
			defer inflight.Release(weight)
			if p.State == fndiff.StateChanged &&
				norm.RelocOnly(oldObj.Arch, p.Old.Code(), p.New.Code(),
					p.Old.Addr, p.New.Addr, oldObj.Lookup, newObj.Lookup, oldObj.DataSym, newObj.DataSym) {
				// Provably relocation-only: skip disassembly.
				results[i] = &analysis{pair: p, noise: true}
				return nil
			}

			var oldInsts, newInsts []norm.Inst
			var err error
			if p.Old != nil {
				oldInsts, err = oldObj.Disassemble(p.Old)
				if err != nil {
					return fmt.Errorf("disassembling old %s: %w", p.Name, err)
				}
			}
			if p.New != nil {
				newInsts, err = newObj.Disassemble(p.New)
				if err != nil {
					return fmt.Errorf("disassembling new %s: %w", p.Name, err)
				}
			}

			a := &analysis{pair: p}
			results[i] = a
			if p.State == fndiff.StateChanged {
				oldLines, newLines := fndiff.AlignLabels(
					norm.NormalizeLines(p.Old.Name, oldInsts, opts.For(oldObj)),
					norm.NormalizeLines(p.New.Name, newInsts, opts.For(newObj)))
				// Relocation-only pairs need no edit script, and most
				// pairs of a large binary are that: keeping an edit per
				// instruction for all of them until the loop ends would
				// dominate the peak memory of the run. Equal lines do not
				// imply equal size: a short and a near jump render the
				// same once targets become labels. Such a pair stays
				// changed so its size delta is not reported as noise.
				a.noise = p.Old.Size == p.New.Size && slices.Equal(oldLines, newLines)
				if a.noise {
					return nil
				}
				a.edits = fndiff.Diff(oldLines, newLines)
				a.oldAddrs = norm.Addrs(oldInsts)
				a.newAddrs = norm.Addrs(newInsts)
			}

			oldSpills, oldSlots := countSpills(oldObj.Arch, oldInsts)
			newSpills, newSlots := countSpills(oldObj.Arch, newInsts)
			a.opDelta = countOps(ops(oldInsts)).Delta(countOps(ops(newInsts)))
			a.instDelta = a.opDelta.Total()
			a.spillDelta = newSpills - oldSpills
			a.slotDelta = newSlots - oldSlots
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	return results, nil
}

// bodySimilar returns the rename-detection score for
// fndiff.MatchRenames, which only offers functions of the same
// package: zero unless the sizes are within 20% and the normalized
// bodies are similar (see similarity). The score is called for every
// added×removed candidate, so normalized bodies are memoized. It is not
// safe for concurrent use.
func bodySimilar(old, new *Binary, opts norm.Options) func(oldF, newF *objfile.Func) int {
	// Each side normalizes under its own symbol name so
	// self-referencing branches become labels on both sides and a
	// pure rename compares equal.
	normalized := func(bin *Binary) func(*objfile.Func) []string {
		memo := map[*objfile.Func][]string{}
		opts := opts.For(bin.obj)
		return func(f *objfile.Func) []string {
			lines, ok := memo[f]
			if !ok {
				if insts, err := bin.obj.Disassemble(f); err == nil {
					lines = norm.Normalize(f.Name, insts, opts)
				}
				memo[f] = lines
			}
			return lines
		}
	}
	oldLines, newLines := normalized(old), normalized(new)

	return func(oldF, newF *objfile.Func) int {
		small, large := oldF.Size, newF.Size
		if small > large {
			small, large = large, small
		}
		if small*5 < large*4 {
			return 0
		}
		return similarity(oldLines(oldF), newLines(newF))
	}
}

// similarity returns how alike two normalized bodies are, in per mille
// of the longer body's lines that the edit script keeps equal. It is
// zero below 900, and zero when either body is empty, so that nothing
// is matched on the absence of code. The edit script is only computed
// once cheap bounds allow a match.
func similarity(a, b []string) int {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	longest := max(len(a), len(b))
	need := longest * 9
	// Common lines are at most the shorter side, and at most the
	// multiset intersection; both bound the edit script's matches.
	if min(len(a), len(b))*10 < need || commonLines(a, b)*10 < need {
		return 0
	}
	equal := 0
	for _, e := range fndiff.Diff(a, b) {
		if e.Op == fndiff.OpEqual {
			equal++
		}
	}
	if equal*10 < need {
		return 0
	}
	return equal * 1000 / longest
}

// commonLines counts the lines of a and b in common, as a multiset.
func commonLines(a, b []string) int {
	counts := make(map[string]int, len(a))
	for _, l := range a {
		counts[l]++
	}
	common := 0
	for _, l := range b {
		if counts[l] > 0 {
			counts[l]--
			common++
		}
	}
	return common
}
