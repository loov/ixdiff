// Package norm rewrites disassembled instructions into diff-ready
// text, masking operands that change only because code or data moved.
package norm

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/loov/disasm/analysis"
	"github.com/loov/disasm/objfile"
)

// Inst is a decoded instruction; Op is "" for undecodable bytes.
type Inst = objfile.Inst

// SymLookup resolves a target address to the name and base address of
// the symbol containing it, or ("", 0) when unknown. It matches the
// signature of objfile.Binary.Lookup.
type SymLookup func(addr uint64) (name string, base uint64)

// Addrs returns the address of every instruction.
func Addrs(insts []Inst) []uint64 {
	out := make([]uint64, len(insts))
	for i, in := range insts {
		out[i] = in.Addr
	}
	return out
}

// Line is one normalized instruction. When the instruction branches
// inside the function, Target is the index of the target instruction
// and Text contains an internal marker where the label belongs; use
// Render to substitute the final label text.
type Line struct {
	Text   string
	Target int // target instruction index; -1 when not a branch
}

// targetMark is the placeholder inside Line.Text replaced by the
// label during Render. Assembly text never contains control bytes.
const targetMark = "\x01"

// Normalize renders instructions as diff-ready lines: NormalizeLines
// with labels numbered by target order.
func Normalize(name string, insts []Inst, opts Options) []string {
	lines := NormalizeLines(name, insts, opts)
	return Render(lines, TargetOrderLabels(lines))
}

// NormalizeLines rewrites instructions into diff-ready lines by
// removing operands that change whenever code or data moves in the
// binary, while keeping everything an optimization could genuinely
// change:
//
//   - branch targets inside the function become label slots, resolved
//     by Render
//   - absolute addresses that do not resolve to anything become <addr>
//   - IP-relative data displacements (amd64) become <data>(IP)
//   - ADRP page offsets (arm64) become <page>(PC), and the follow-up
//     low-12-bit immediates on ADRP'd registers resolve through DataSym
//     or mask as <lo>
//   - pc-relative data references (s390x larl etc.) become <addr>(PC)
//   - ADDIS $0 upper halves (ppc64) become <hi>, and the follow-up
//     low-16-bit immediates on ADDIS'd registers are resolved the
//     same way as ADRP follow-ups
//   - AUIPC upper immediates (riscv64) and PCALAU12I page immediates
//     (loong64) become $<page>, with the same <lo> treatment for
//     follow-up immediates on their registers
//   - address-valued immediates, including arm literal-pool WORDs,
//     resolve through DataSym or mask as $<addr>
//
// Call targets are expected to be symbolized already, as
// objfile.Binary.Disassemble does. Plain immediates are kept untouched.
func NormalizeLines(name string, insts []Inst, opts Options) []Line {
	n := norm{name: name, opts: opts, indexAt: make(map[uint64]int, len(insts))}
	for i, in := range insts {
		n.indexAt[in.Addr] = i
	}
	if len(insts) > 0 {
		n.start = insts[0].Addr
	}

	// adrp maps registers holding a partial address — an ADRP page
	// (arm64), an AUIPC pc-plus-upper (riscv64), a PCALAU12I page
	// (loong64), or an ADDIS $0 upper half (ppc64) — to that base, so
	// follow-up low-bit immediates can be resolved to symbols.
	adrp := map[string]uint64{}

	lines := make([]Line, len(insts))
	for i, in := range insts {
		if text, ok := wasmNorm(in, n.opts); ok {
			lines[i] = Line{Text: text, Target: -1}
			continue
		}
		// riscv64 renders the zero-displacement completion of an
		// AUIPC pair, ADDI $0, Xn, Xd, as MOV Xn, Xd, hiding the
		// symbol. Put the ADDI form back so the pair rule in arg
		// resolves it; otherwise a symbol landing exactly on the
		// AUIPC page boundary diffs against the same reference
		// written with a nonzero offset. The prefix check keeps the
		// regexp off every other instruction.
		if len(adrp) > 0 && strings.HasPrefix(in.Text, "MOV X") {
			if m := rvMovReg.FindStringSubmatch(in.Text); m != nil {
				if _, tracked := adrp[m[1]]; tracked {
					in.Op, in.Text = "ADDI", "ADDI $0, "+m[1]+", "+m[2]
				}
			}
		}
		op, rest, hasArgs := strings.Cut(in.Text, " ")
		if !hasArgs {
			lines[i] = Line{Text: in.Text, Target: -1}
			continue
		}
		n.target = -1
		// ppc64 GoSyntax joins operands with a bare comma, the other
		// architectures with comma-space; strip the optional space.
		args := strings.Split(rest, ",")
		for j, arg := range args {
			args[j] = n.arg(in, strings.TrimPrefix(arg, " "), adrp)
		}
		dest := lastOperand(rest)
		switch in.Op {
		case "ADRP", "AUIPC", "PCALAU12I":
			// R0 is the loong64 hardwired zero register: a PCALAU12I
			// writing it materializes nothing trackable.
			zero := in.Op == "PCALAU12I" && dest == "R0"
			if page, ok := pairPage(in); ok && !zero {
				adrp[dest] = page
			} else {
				delete(adrp, dest)
			}
		case "ADDIS":
			if base, ok := addisBase(in); ok {
				adrp[dest] = base
			} else {
				delete(adrp, dest)
			}
		default:
			untrackWrites(adrp, in, op, rest)
		}
		lines[i] = Line{Text: op + " " + strings.Join(args, ", "), Target: n.target}
	}
	return lines
}

// lastOperand returns the last operand of rest, keeping a
// parenthesized register list like LDP's "(R1, R2)" whole.
func lastOperand(rest string) string {
	depth := 0
	for i := len(rest) - 1; i >= 0; i-- {
		switch rest[i] {
		case ')':
			depth++
		case '(':
			depth--
		case ',':
			if depth == 0 {
				return strings.TrimPrefix(rest[i+1:], " ")
			}
		}
	}
	return rest
}

// trackedReg matches the general registers a partial address can be
// tracked in.
var trackedReg = regexp.MustCompile(`\b[RX]\d+\b`)

// untrackWrites stops tracking every register an instruction may
// overwrite: all of them across a call, every register named by a
// writeback form (arm .P and .W, ppc64 update forms ending in U), and
// otherwise the registers of the destination unless it is a memory
// operand. Untracking too much only leaves a later reuse of the base
// unresolved, and Go code reloads the base for every reference.
func untrackWrites(adrp map[string]uint64, in Inst, op, rest string) {
	if isCall(in, op) {
		clear(adrp)
		return
	}
	scope := lastOperand(rest)
	if strings.HasSuffix(op, ".P") || strings.HasSuffix(op, ".W") || strings.HasSuffix(op, "U") {
		scope = rest
	} else if strings.Contains(scope, "(") && !strings.Contains(scope, ",") {
		return
	}
	for _, reg := range trackedReg.FindAllString(scope, -1) {
		delete(adrp, reg)
	}
}

// isCall reports whether in calls a subroutine. Inst.Call is set by the
// decoder; the rendered mnemonic covers instructions built elsewhere.
func isCall(in Inst, op string) bool {
	base, _, _ := strings.Cut(op, ".")
	return in.Call || base == "CALL" || base == "BL" || base == "BLX"
}

// isJump reports whether the rendered mnemonic op is a jump or
// conditional branch on any supported architecture: x86 and riscv64
// J*, the B* families, and arm64 CBZ/TBZ and their negations.
func isJump(op string) bool {
	return strings.HasPrefix(op, "J") || strings.HasPrefix(op, "B") ||
		strings.HasPrefix(op, "CB") || strings.HasPrefix(op, "TB")
}

// Render substitutes each line's label slot using labelOf, which maps
// a target instruction index to its label text.
func Render(lines []Line, labelOf func(int) string) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		if l.Target >= 0 {
			out[i] = strings.Replace(l.Text, targetMark, labelOf(l.Target), 1)
		} else {
			out[i] = l.Text
		}
	}
	return out
}

// Targets returns the distinct branch targets of lines in instruction
// order.
func Targets(lines []Line) []int {
	var targets []int
	for _, l := range lines {
		if l.Target >= 0 {
			targets = append(targets, l.Target)
		}
	}
	slices.Sort(targets)
	return slices.Compact(targets)
}

// TargetOrderLabels numbers the distinct branch targets of lines as
// L1..Ln in instruction order. Numbering by target order rather than
// instruction index keeps labels stable when non-target instructions
// are inserted or removed. The returned function panics for an index
// that is not a target of lines.
func TargetOrderLabels(lines []Line) func(int) string {
	targets := Targets(lines)
	return func(target int) string {
		i, ok := slices.BinarySearch(targets, target)
		if !ok {
			panic("norm: label requested for non-target " + strconv.Itoa(target))
		}
		return "L" + strconv.Itoa(i+1)
	}
}

// Options selects optional normalization rules.
type Options struct {
	// MaskSP masks stack-pointer displacements as <sp>(reg). A frame
	// size change shifts every stack offset in the function; masking
	// them keeps such a change to a single diff line at the cost of
	// hiding genuine spill-slot changes.
	MaskSP bool

	// Arch selects the architecture-specific stack-pointer register
	// for MaskSP. An empty Arch matches the SP, RSP, and X2
	// displacement forms; an unknown Arch masks nothing.
	Arch string

	// IsAddr reports whether a value is an address inside the binary.
	// When set, hex immediates recognized as addresses are masked as
	// $<addr>: a constant like a loaded rodata pointer is relocation
	// noise, while small ordinary constants are left untouched.
	IsAddr func(uint64) bool

	// DataSym resolves an address to the name, base address, and size
	// of the data symbol containing it. When set, data references
	// render as sym+off instead of being masked, so a load that
	// switched to a different global is visible in the diff.
	DataSym DataLookup
}

// For returns o with the address and data-symbol resolvers of b. Every
// side of a comparison normalizes with its own binary's resolvers.
func (o Options) For(b *objfile.Binary) Options {
	o.IsAddr = b.Contains
	o.DataSym = b.DataSym
	return o
}

// norm carries the per-function state used to normalize operands.
type norm struct {
	name    string
	opts    Options
	start   uint64
	indexAt map[uint64]int
	// target is the branch target index of the instruction being
	// rewritten, -1 when it has none.
	target int
}

var (
	bareHex = regexp.MustCompile(`^0x[0-9a-f]+$`)
	pcRel   = regexp.MustCompile(`^(-?\d+)\(PC\)$`)
	ipDisp  = regexp.MustCompile(`^-?(0x[0-9a-f]+|\d+)\(IP\)$`)
	symRef  = regexp.MustCompile(`^(.+?)(\+\d+)?\(SB\)$`)
)

var (
	immArg = regexp.MustCompile(`^\$\d+$`)
	immSig = regexp.MustCompile(`^\$-?\d+$`)
	immHex = regexp.MustCompile(`^\$0x[0-9a-f]+$`)
	// A zero displacement renders as a bare (Rn), so the offset part
	// is optional: masking must treat 0(Rn) and (Rn) alike or an
	// offset shifting to or from zero leaks through.
	dispArg = regexp.MustCompile(`^(-?\d+)?\((R\d+|RSP|X\d+)\)$`)
	// riscv64 register move, the rendering of ADDI $0, Xn, Xd.
	rvMovReg = regexp.MustCompile(`^MOV (X\d+), (X\d+)$`)
)

// wasmTypeIdx matches a WAT type-index immediate, as printed for
// call_indirect and typed blocks.
var wasmTypeIdx = regexp.MustCompile(`\(type \d+\)`)

// wasmNorm applies the wasm normalization rules to one instruction,
// reporting whether one applied. Wasm branches are relative depths and
// call targets are symbolized at decode time, so only two operand
// kinds shift between builds without semantic change:
//
//   - i32.const/i64.const immediates recognized as addresses in the
//     module's data become <addr>: data layout shifts freely
//   - type-index immediates become (type <t>): the type section is
//     renumbered whenever an unrelated signature is added
//
// The mnemonics and the "(type N)" form never occur in x86 or arm64
// renderings, so the rules key on them directly.
func wasmNorm(in Inst, opts Options) (string, bool) {
	if in.Op == "i32.const" || in.Op == "i64.const" {
		arg := strings.TrimPrefix(in.Text, in.Op+" ")
		if opts.IsAddr != nil {
			// Go 1.28+ sets bit 63 on wasm PCs, so they print negative.
			if v, err := strconv.ParseInt(arg, 10, 64); err == nil && opts.IsAddr(uint64(v)) {
				return in.Op + " <addr>", true
			}
		}
		return "", false
	}
	if strings.Contains(in.Text, "(type ") {
		return wasmTypeIdx.ReplaceAllString(in.Text, "(type <t>)"), true
	}
	return "", false
}

// arg rewrites a single operand according to the Normalize rules;
// operands it does not recognize pass through unchanged. adrp maps
// registers currently holding a partial address (ADRP, AUIPC,
// PCALAU12I, or ADDIS) to that base.
func (n *norm) arg(in Inst, arg string, adrp map[string]uint64) string {
	if n.opts.MaskSP {
		if reg, ok := analysis.StackRef(n.opts.Arch, arg); ok {
			return "<sp>" + reg
		}
	}
	if m := dispArg.FindStringSubmatch(arg); m != nil {
		if base, ok := adrp[m[2]]; ok {
			off := m[1]
			if off == "" {
				off = "0"
			}
			if ref, ok := n.lo(base, off); ok {
				return ref + "(" + m[2] + ")"
			}
		}
	}
	if n.opts.IsAddr != nil && immHex.MatchString(arg) {
		if v, err := strconv.ParseUint(arg[1:], 0, 64); err == nil && n.opts.IsAddr(v) {
			if ref, ok := n.data(v); ok {
				return "$" + ref
			}
			return "$<addr>"
		}
	}
	if (in.Op == "AUIPC" || in.Op == "PCALAU12I") && immSig.MatchString(arg) {
		// The AUIPC/PCALAU12I upper immediate shifts whenever code or
		// data moves.
		return "$<page>"
	}
	if in.Op == "ADDI.D" && immSig.MatchString(arg) {
		// ADDV $lo12, Rn(, Rd) completing a PCALAU12I pair; in the
		// two-operand rendering the destination doubles as Rn.
		if rest, ok := strings.CutPrefix(in.Text, "ADDV "+arg+", "); ok {
			reg, _, _ := strings.Cut(rest, ",")
			if base, tracked := adrp[reg]; tracked {
				if ref, ok := n.lo(base, arg[1:]); ok {
					return "$" + ref
				}
			}
		}
	}
	if in.Op == "ADDIS" && arg != "$0" && immSig.MatchString(arg) &&
		strings.HasPrefix(in.Text, "ADDIS $0,") {
		// The upper half of a ppc64 absolute address, the analogue of
		// the ADRP page offset.
		return "<hi>"
	}
	if in.Op == "ADD" && immSig.MatchString(arg) {
		// ADD Ra,$lo,Rd completing an ADDIS pair (ppc64 operand
		// order: the base register comes first).
		if rest, ok := strings.CutPrefix(in.Text, "ADD "); ok {
			if reg, imms, ok := strings.Cut(rest, ","); ok && strings.HasPrefix(imms, arg+",") {
				if base, tracked := adrp[reg]; tracked {
					if ref, ok := n.lo(base, arg[1:]); ok {
						return "$" + ref
					}
				}
			}
		}
	}
	if (in.Op == "ADD" || in.Op == "ADDI") && immSig.MatchString(arg) {
		// ADD $lo12, Rn, Rd (arm64) or ADDI $lo12, Xn, Xd (riscv64,
		// signed) completing an ADRP/AUIPC pair.
		if rest, ok := strings.CutPrefix(in.Text, in.Op+" "+arg+", "); ok {
			if reg, _, ok := strings.Cut(rest, ","); ok {
				if base, tracked := adrp[reg]; tracked {
					if ref, ok := n.lo(base, arg[1:]); ok {
						return "$" + ref
					}
				}
			}
		}
	}
	switch {
	case bareHex.MatchString(arg):
		// amd64 branch target or unresolved absolute address.
		v, err := strconv.ParseUint(arg, 0, 64)
		if err == nil {
			if idx, ok := n.indexAt[v]; ok {
				return n.mark(idx)
			}
		}
		return "<addr>"

	case pcRel.MatchString(arg):
		// pc-relative branch. Branches inside the function become
		// labels; anything else — including s390x relative data
		// references (LARL and friends), whose exact byte offset the
		// off(PC) rendering truncates away — is masked as relocation
		// noise. ADRP and ADR render raw byte offsets instead: ADRP
		// is handled by the page computation, ADR is pure address
		// materialization masked like any moving address.
		if in.Op == "ADRP" {
			return "<page>(PC)"
		}
		if in.Op == "ADR" {
			return "<addr>(PC)"
		}
		m := pcRel.FindStringSubmatch(arg)
		if d, err := strconv.ParseInt(m[1], 10, 64); err == nil {
			if idx, ok := n.pcTarget(in, d); ok {
				return n.mark(idx)
			}
		}
		return "<addr>(PC)"

	case ipDisp.MatchString(arg):
		// amd64 IP-relative data reference; the target is relative
		// to the next instruction.
		if disp, err := strconv.ParseInt(strings.TrimSuffix(arg, "(IP)"), 0, 64); err == nil {
			target := uint64(int64(in.Addr) + int64(in.Len) + disp)
			if ref, ok := n.data(target); ok {
				return ref + "(IP)"
			}
		}
		return "<data>(IP)"

	default:
		// A jump to the function itself, or a reference into its
		// body, is a branch; resolved targets render as
		// name+decimal(SB). A recursive call or an address load of
		// the entry keeps the name.
		m := symRef.FindStringSubmatch(arg)
		if m == nil || m[1] != n.name {
			return arg
		}
		var off uint64
		if m[2] != "" {
			var err error
			if off, err = strconv.ParseUint(m[2][1:], 10, 64); err != nil {
				return arg
			}
		}
		op, _, _ := strings.Cut(in.Text, " ")
		if isCall(in, op) || off == 0 && !isJump(op) {
			return arg
		}
		if idx, ok := n.indexAt[n.start+off]; ok {
			return n.mark(idx)
		}
		return arg
	}
}

// pcTarget finds the instruction an off(PC) operand of in points at.
// The renderers print the byte offset divided by the instruction
// length, truncated toward zero: exact for arm64 and loong64, whose
// instructions are all 4 bytes, but only a bound on s390x, whose
// instructions are 2, 4, or 6 bytes. The exact target is in.Ref when
// the decoder recorded one; otherwise the target is accepted only when
// a single instruction starts inside the truncation window.
func (n *norm) pcTarget(in Inst, d int64) (int, bool) {
	unit := int64(in.Len)
	lo, hi := d*unit, d*unit+unit-1
	if d < 0 {
		lo, hi = d*unit-unit+1, d*unit
	} else if d == 0 {
		lo = -unit + 1
	}
	from, to := uint64(int64(in.Addr)+lo), uint64(int64(in.Addr)+hi)
	if in.HasRef {
		if in.Ref < from || in.Ref > to {
			return 0, false
		}
		idx, ok := n.indexAt[in.Ref]
		return idx, ok
	}
	found, count := 0, 0
	for a := from; a <= to; a++ {
		if idx, ok := n.indexAt[a]; ok {
			found, count = idx, count+1
		}
	}
	return found, count == 1
}

// lo resolves a low-part immediate, the decimal text imm, added to
// the tracked partial address base: the data reference when DataSym
// resolves it, <lo> otherwise. It reports false when imm does not
// parse, leaving the operand to the other rules.
func (n *norm) lo(base uint64, imm string) (string, bool) {
	off, err := strconv.ParseInt(imm, 10, 64)
	if err != nil {
		return "", false
	}
	if ref, ok := n.data(base + uint64(off)); ok {
		return ref, true
	}
	return "<lo>", true
}

// mark records the branch target of the current instruction and
// returns the label placeholder.
func (n *norm) mark(idx int) string {
	n.target = idx
	return targetMark
}

// data resolves addr through the DataSym option, rendering the
// reference as name+offset. Resolution is trusted only for small,
// precisely-sized symbols: references into larger blobs — aggregates
// like runtime.rodata, or anonymous data attributed to whichever
// marker symbol happens to precede it — fall back to the plain masks,
// since both their offsets and their attributed names shift freely
// between builds.
func (n *norm) data(addr uint64) (ref string, ok bool) {
	if n.opts.DataSym == nil {
		return "", false
	}
	name, base, size := n.opts.DataSym(addr)
	if dataMasked(name, size) {
		return "", false
	}
	name = maskGenNumber(name)
	if addr == base {
		return name, true
	}
	return name + "+" + strconv.FormatUint(addr-base, 10), true
}

// genNumbered matches compiler-generated data symbols whose trailing
// sequence number is renumbered whenever unrelated code is added, like
// pkg..typeAssert.4 or pkg..stmp_12.
var genNumbered = regexp.MustCompile(`(\.\.[A-Za-z]+[._])\d+$`)

// maskGenNumber masks the arbitrary sequence number of generated
// symbol names so renumbering does not read as a change.
func maskGenNumber(name string) string {
	return genNumbered.ReplaceAllString(name, "$1<n>")
}

// pairPage computes the address the first instruction of an address
// materialization pair produces: the page address of an arm64 ADRP,
// the pc-plus-upper-immediate of a riscv64 AUIPC, or the page address
// of a loong64 PCALAU12I (whose immediate counts 4KiB pages).
func pairPage(in Inst) (uint64, bool) {
	_, rest, ok := strings.Cut(in.Text, " ")
	if !ok {
		return 0, false
	}
	first, _, _ := strings.Cut(rest, ", ")
	switch in.Op {
	case "AUIPC":
		// GoSyntax renders the raw 20-bit upper immediate as $imm;
		// the instruction adds imm<<12, sign-extended, to the pc.
		if !immArg.MatchString(first) {
			return 0, false
		}
		imm, err := strconv.ParseUint(first[1:], 10, 32)
		if err != nil {
			return 0, false
		}
		return in.Addr + uint64(int64(int32(uint32(imm)<<12))), true
	case "PCALAU12I":
		if !immSig.MatchString(first) {
			return 0, false
		}
		pages, err := strconv.ParseInt(first[1:], 10, 64)
		if err != nil {
			return 0, false
		}
		return uint64(int64(in.Addr)&^0xFFF + pages<<12), true
	default:
		m := pcRel.FindStringSubmatch(first)
		if m == nil {
			return 0, false
		}
		off, err := strconv.ParseInt(m[1], 10, 64)
		if err != nil {
			return 0, false
		}
		return uint64(int64(in.Addr)&^0xFFF + off), true
	}
}

// addisBase computes the absolute base address a ppc64
// "ADDIS $0,$hi,Rd" materializes: hi sign-extended and shifted left
// 16. Any other ADDIS form reports false.
func addisBase(in Inst) (uint64, bool) {
	rest, ok := strings.CutPrefix(in.Text, "ADDIS $0,")
	if !ok {
		return 0, false
	}
	imm, _, ok := strings.Cut(rest, ",")
	if !ok || !immSig.MatchString(imm) {
		return 0, false
	}
	hi, err := strconv.ParseInt(imm[1:], 10, 64)
	if err != nil {
		return 0, false
	}
	return uint64(hi << 16), true
}
