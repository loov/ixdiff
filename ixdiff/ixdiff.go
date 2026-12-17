// Package ixdiff compares the assembly of two compiled binaries.
//
// It loads ELF, Mach-O, PE, wasm, and Go compile-archive files, pairs
// their functions by name (detecting likely renames), and classifies
// every pair: byte-identical, changed, differing only by relocation,
// added, or removed. Changed pairs carry a normalized instruction-level
// edit script whose labels and moved-address operands are stable across
// layout shifts, so the diff shows real code generation changes rather
// than linker noise.
//
// Typical use:
//
//	oldBin, err := ixdiff.Open("app.v1")
//	if err != nil { ... }
//	defer oldBin.Close()
//	newBin, err := ixdiff.Open("app.v2")
//	if err != nil { ... }
//	defer newBin.Close()
//	diff, err := ixdiff.Compare(oldBin, newBin, nil)
//	if err != nil { ... }
//	for _, p := range diff.Pairs() {
//		if p.State == ixdiff.Changed {
//			lines, err := diff.Lines(p)
//			...
//		}
//	}
package ixdiff

import (
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/loov/disasm/objfile"
	"github.com/loov/ixdiff/internal/norm"
)

// Binary is a loaded binary, backed by a read-only memory mapping of
// the file. Everything that reads code needs the mapping: Func.Code,
// the decoding Func methods, Compare, and Diff.Lines for added and
// removed pairs. Keep the binary open while any of them is in use.
type Binary struct {
	path string
	obj  *objfile.Binary
	// closed lets Compare refuse a closed binary: its functions'
	// Code is nil then, which would compare as identical.
	closed atomic.Bool

	// once guards the lazily built function views below.
	once   sync.Once
	funcs  []*Func
	byName map[string]*Func
}

// Open maps the binary at path and parses it. The file format is
// detected from its magic bytes; ELF, Mach-O, PE, wasm, and Go compile
// archives are recognized.
func Open(path string) (*Binary, error) {
	obj, err := objfile.Open(path)
	if err != nil {
		return nil, err
	}
	return &Binary{path: path, obj: obj}, nil
}

// Close releases the binary's file mapping. Afterwards Func.Code
// slices are invalid, and decoding through the binary (Func.Text,
// Func.Stats and the like, Compare, Diff.Lines for added and removed
// pairs) returns an error wrapping objfile.ErrClosed. Close must not
// run concurrently with those.
func (b *Binary) Close() error {
	b.closed.Store(true)
	return b.obj.Close()
}

// disassemble decodes fn; once the binary is closed the error wraps
// objfile.ErrClosed.
func (b *Binary) disassemble(fn *objfile.Func) ([]norm.Inst, error) {
	insts, err := b.obj.Disassemble(fn)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", b.path, err)
	}
	return insts, nil
}

// Object returns the underlying object file. It shares b's mapping and
// is valid only until b is closed.
func (b *Binary) Object() *objfile.Binary { return b.obj }

// Path returns the path the binary was opened from.
func (b *Binary) Path() string { return b.path }

// Arch returns the Go name of the binary's instruction set, such as
// "amd64" or "arm64".
func (b *Binary) Arch() string { return b.obj.Arch }

// init builds the function views once.
func (b *Binary) init() {
	b.once.Do(func() {
		b.byName = make(map[string]*Func, len(b.obj.Funcs))
		b.funcs = make([]*Func, 0, len(b.obj.Funcs))
		for i := range b.obj.Funcs {
			fn := &b.obj.Funcs[i]
			name := fn.Name
			if _, dup := b.byName[name]; dup {
				continue // ABI wrappers repeat names; keep the first
			}
			f := &Func{
				Name:    name,
				Package: pkgOf(name),
				Addr:    fn.Addr,
				Size:    int64(fn.Size),
				obj:     fn,
				bin:     b,
			}
			b.byName[name] = f
			b.funcs = append(b.funcs, f)
		}
	})
}

// Funcs returns every function of the binary in address order. The
// returned slice is shared and must not be modified.
func (b *Binary) Funcs() []*Func {
	b.init()
	return b.funcs
}

// Func returns the function with the exact symbol name.
func (b *Binary) Func(name string) (*Func, bool) {
	b.init()
	f, ok := b.byName[name]
	return f, ok
}

// TextBytes returns the number of bytes covered by functions. Every
// function symbol counts, including ABI wrappers that [Binary.Funcs]
// omits because they repeat a name; bytes covered by several symbols
// (aliases) count once.
func (b *Binary) TextBytes() int64 {
	text, _ := b.layout()
	return text
}

// Padding is the space between functions, split by gap size: Align
// holds gaps of at most 64 bytes (ordinary function alignment) and
// Large the rest, which usually indicates non-symbol code or data
// interleaved with the text section.
type Padding struct {
	Align, Large int64
}

// Padding sums the gaps between the address-sorted functions of the
// binary. Together with [Binary.TextBytes] it accounts for every byte
// from the first function to the end of the last. Go compile archives
// have no memory layout, so their padding is zero.
func (b *Binary) Padding() Padding {
	if b.obj.NoLayout {
		return Padding{}
	}
	_, pad := b.layout()
	return pad
}

// layout walks every function symbol in address order, including the
// duplicate-named ones, and splits the text span into bytes covered by
// functions and the gaps between them.
func (b *Binary) layout() (text int64, pad Padding) {
	var end uint64
	for i, f := range b.obj.Funcs {
		start := max(f.Addr, end)
		if i > 0 && f.Addr > end {
			if gap := int64(f.Addr - end); gap <= 64 {
				pad.Align += gap
			} else {
				pad.Large += gap
			}
		}
		if e := f.Addr + f.Size; e > start {
			text += int64(e - start)
			end = e
		}
	}
	return text, pad
}

// Func is a single function inside a binary. Its methods read the
// binary's mapping, so they need the [Binary] open. A *Func from
// [Binary.Funcs], [Binary.Func] or a [Pair] is shared: do not modify
// its fields.
type Func struct {
	Name    string
	Package string // the package part of Name, e.g. "net/url"; empty for non-Go symbols without a dot
	Addr    uint64 // virtual address; wasm: function index; archives: file offset
	Size    int64  // size of the function body in bytes

	obj *objfile.Func
	bin *Binary
}

// Code returns the machine code of the function. The returned slice
// aliases the binary's file mapping and must not be modified.
func (f *Func) Code() []byte { return f.obj.Code() }

// Inst is a single decoded instruction.
type Inst struct {
	Addr uint64 // virtual address of the instruction
	Text string // Go-syntax rendering, e.g. "CALL runtime.mallocgc(SB)"
}

// Text disassembles the function, resolving call and data targets to
// symbol names.
func (f *Func) Text() ([]Inst, error) {
	insts, err := f.decode()
	if err != nil {
		return nil, err
	}
	out := make([]Inst, len(insts))
	for i, in := range insts {
		out[i] = Inst{Addr: in.Addr, Text: in.Text}
	}
	return out, nil
}

// Ops disassembles the function and counts its instruction mnemonics.
// BYTE pseudo-instructions (padding and undecodable bytes) are
// excluded: they are not code. Every call decodes the function again;
// [Func.Stats] computes Ops, Spills, and StackSlots from one decode.
func (f *Func) Ops() (OpCount, error) {
	insts, err := f.decode()
	if err != nil {
		return nil, err
	}
	return countOps(ops(insts)), nil
}

// Spills disassembles the function and counts the registers its stack
// accesses move: register spills and reloads, but also stack-passed
// call arguments and register saves, which use the same addressing.
// Accesses made through a scratch register holding a stack address
// are included; [github.com/loov/disasm/analysis.StackAccesses]
// defines what counts.
// Every call decodes the function again; see [Func.Stats].
func (f *Func) Spills() (int, error) {
	insts, err := f.decode()
	if err != nil {
		return 0, err
	}
	spills, _ := countSpills(f.bin.obj.Arch, insts)
	return spills, nil
}

// StackSlots disassembles the function and counts the 8-byte stack
// slots its stack accesses touch. Unlike [Func.Spills] it measures
// memory traffic, so pair/vector/scalar lowering conversions with the
// same traffic count the same. Every call decodes the function again;
// see [Func.Stats].
func (f *Func) StackSlots() (int, error) {
	insts, err := f.decode()
	if err != nil {
		return 0, err
	}
	_, slots := countSpills(f.bin.obj.Arch, insts)
	return slots, nil
}

// Stats is the per-function summary that [Func.Stats] computes from a
// single disassembly.
type Stats struct {
	Ops        OpCount // as [Func.Ops]
	Spills     int     // as [Func.Spills]
	StackSlots int     // as [Func.StackSlots]
}

// Stats disassembles the function once and computes its opcode
// histogram, spills, and stack slots together, which is cheaper than
// calling [Func.Ops], [Func.Spills], and [Func.StackSlots] in turn.
func (f *Func) Stats() (Stats, error) {
	insts, err := f.decode()
	if err != nil {
		return Stats{}, err
	}
	spills, slots := countSpills(f.bin.obj.Arch, insts)
	return Stats{Ops: countOps(ops(insts)), Spills: spills, StackSlots: slots}, nil
}

// decode disassembles the function.
func (f *Func) decode() ([]norm.Inst, error) {
	return f.bin.disassemble(f.obj)
}

// ops extracts the mnemonics of insts, skipping BYTE pseudo-
// instructions: padding is not code and would pollute the statistics.
func ops(insts []norm.Inst) []string {
	out := make([]string, 0, len(insts))
	for _, in := range insts {
		if in.Op != "" {
			out = append(out, in.Op)
		}
	}
	return out
}
