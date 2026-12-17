package norm

import (
	"bytes"
	"encoding/binary"
	"strings"

	"github.com/loov/disasm/objfile"
)

// DataLookup resolves an address to the name, base address, and size
// of the data symbol containing it, or ("", 0, 0) when unknown. It
// matches the signature of objfile.Binary.DataSym.
type DataLookup func(addr uint64) (name string, base, size uint64)

// bigDataSym is the size above which a data symbol is treated as an
// aggregate blob whose internal offsets shift freely between builds;
// offsets into such symbols are masked rather than compared.
const bigDataSym = 4096

// sectionMarkers are linker-generated section boundary symbols; data
// resolving to them is anonymous neighboring data, not a reference to
// the marker, so such references are always masked.
var sectionMarkers = map[string]bool{
	"runtime.text": true, "runtime.etext": true,
	"runtime.rodata": true, "runtime.erodata": true,
	"runtime.types": true, "runtime.etypes": true,
	"runtime.data": true, "runtime.edata": true,
	"runtime.bss": true, "runtime.ebss": true,
	"runtime.gcdata": true, "runtime.egcdata": true,
	"runtime.gcbss": true, "runtime.egcbss": true,
	"runtime.noptrdata": true, "runtime.enoptrdata": true,
	"runtime.noptrbss": true, "runtime.enoptrbss": true,
	"runtime.covctrs": true, "runtime.ecovctrs": true,
	"runtime.itablink": true, "runtime.eitablink": true,
	"runtime.end": true, "runtime.zerobase": true,
	"runtime.rathole": true,
}

// dataMasked reports whether a resolved data symbol is untrustworthy
// for identity comparison: unresolved, an aggregate blob, a section
// marker, or linker-generated function metadata.
func dataMasked(name string, size uint64) bool {
	return name == "" || size > bigDataSym ||
		sectionMarkers[name] || strings.HasPrefix(name, "go:func")
}

// RelocOnly reports whether two equal-length function bodies differ
// only in relocation-bearing fields, without disassembling. A true
// result means the full normalize-and-diff pipeline would classify
// the pair as relocation-only noise; false means unknown, and the
// caller must fall back to full analysis. The sym lookups resolve
// branch targets and the data lookups resolve data references
// (page-based ADRP/AUIPC/PCALAU12I pairs, literal-pool words on arm),
// so a call or load retargeted to a different symbol is never
// mistaken for relocation.
//
// Architectures without a fast path (every one not in the switch
// below, such as ppc64, whose ADDIS/ADD pairs would need tracking
// analogous to arm64 ADRP, s390x, riscv32 and wasm) always report false
// and rely on full analysis; that costs speed, not correctness.
func RelocOnly(arch string, oldCode, newCode []byte, oldAddr, newAddr uint64,
	oldSym, newSym SymLookup, oldData, newData DataLookup) bool {
	if len(oldCode) != len(newCode) {
		return false
	}
	switch arch {
	case "arm64":
		return relocOnlyARM64(oldCode, newCode, oldAddr, newAddr, oldSym, newSym, oldData, newData)
	case "amd64":
		return relocOnlyX86(oldCode, newCode, oldAddr, newAddr, oldSym, newSym, 64)
	case "386":
		return relocOnlyX86(oldCode, newCode, oldAddr, newAddr, oldSym, newSym, 32)
	case "riscv64":
		return relocOnlyRISCV64(oldCode, newCode, oldAddr, newAddr, oldSym, newSym, oldData, newData)
	case "loong64":
		return relocOnlyLoong64(oldCode, newCode, oldAddr, newAddr, oldSym, newSym, oldData, newData)
	case "arm":
		// Raw arm code cannot be split into ARM, Thumb and data the
		// way objfile.Disassemble splits it; see RelocOnlyFunc.
		return false
	default:
		// No fast path: full analysis decides. Only a missed
		// speedup, never wrong.
		return false
	}
}

// RelocOnlyFunc is RelocOnly for two functions of loaded binaries,
// resolving symbols and data through the binaries. On arm it also uses
// the binaries' ARM, Thumb and data regions, as objfile.Disassemble
// does, which raw code cannot provide.
func RelocOnlyFunc(oldBin, newBin *objfile.Binary, oldFn, newFn *objfile.Func) bool {
	oldCode, newCode := oldFn.Code(), newFn.Code()
	if oldBin.Arch != "arm" {
		return RelocOnly(oldBin.Arch, oldCode, newCode, oldFn.Addr, newFn.Addr,
			oldBin.Lookup, newBin.Lookup, oldBin.DataSym, newBin.DataSym)
	}
	if len(oldCode) != len(newCode) {
		return false
	}
	return relocOnlyARM(oldCode, newCode, oldFn.Addr, newFn.Addr,
		oldBin.Lookup, newBin.Lookup, oldBin.DataSym, newBin.DataSym,
		oldBin.Regions(oldFn), newBin.Regions(newFn))
}

// arm64 instruction encodings, per the ARM ARM. Register numbers
// occupy bits 4:0 (Rd/Rt) and 9:5 (Rn).
const (
	armBMask   = 0xFC000000
	armB       = 0x14000000 // B imm26
	armBL      = 0x94000000 // BL imm26
	armADRMask = 0x9F000000
	armADRP    = 0x90000000 // ADRP immlo:30-29 immhi:23-5
	// ADD (immediate, 64-bit, no flags, no shift): imm12 in 21:10.
	armAddMask = 0xFFC00000
	armAdd     = 0x91000000
	// Load/store register, unsigned immediate: imm12 in 21:10,
	// scaled by size (bits 31:30); bit 26 set means SIMD.
	armLdStMask = 0x3B000000
	armLdSt     = 0x39000000
	armSIMD     = 1 << 26
	armImm12    = 0xFFF << 10
)

// relocOnlyARM64 walks both bodies word by word. Differing words are
// accepted only when the difference is confined to a field that
// relocation legitimately changes:
//
//   - B/BL displacement, when the target lies outside the function on
//     both sides (an intra-function branch that changed is real) and
//     both sides resolve to the same symbol at the same offset
//   - the ADRP page immediate
//   - the 12-bit immediate of an ADD or load/store based on an ADRP
//     register, when the combined address resolves to the same data
//     symbol and offset on both sides
//
// Anything else — including any other use of an ADRP-based register,
// whose address semantics this fast path cannot follow — fails,
// leaving the decision to full analysis.
func relocOnlyARM64(oldCode, newCode []byte, oldAddr, newAddr uint64,
	oldSym, newSym SymLookup, oldData, newData DataLookup) bool {
	// tracked marks registers holding an ADRP page address; oldPage
	// and newPage hold that page per side.
	var tracked uint32
	var oldPage, newPage [32]uint64

	n := len(oldCode) &^ 3
	for i := 0; i < n; i += 4 {
		ow := binary.LittleEndian.Uint32(oldCode[i:])
		nw := binary.LittleEndian.Uint32(newCode[i:])
		rn := ow >> 5 & 0x1F

		switch {
		case ow&armADRMask == armADRP && nw&armADRMask == armADRP && ow&0x1F == nw&0x1F:
			// Register 31 in the Rd field of ADRP is XZR: such an
			// ADRP materializes nothing, and a later load/store
			// whose base field holds 31 means SP, not a page.
			if rd := ow & 0x1F; rd != 31 {
				oldPage[rd] = adrpTarget(ow, oldAddr+uint64(i))
				newPage[rd] = adrpTarget(nw, newAddr+uint64(i))
				tracked |= 1 << rd
			}
			continue

		case ow&armBMask == armB && nw&armBMask == armB,
			ow&armBMask == armBL && nw&armBMask == armBL:
			// Checked before the identical-word shortcut: with the
			// functions at different addresses, an identical
			// displacement reaches a different target, which can
			// resolve to a different symbol per side.
			if !sameBranch(branchTarget(ow, oldAddr, uint64(i)), branchTarget(nw, newAddr, uint64(i)),
				oldAddr, newAddr, uint64(len(oldCode)), oldSym, newSym) {
				return false
			}

		case ow == nw && tracked&(1<<rn) == 0:
			// Identical and independent of any page register.

		case ow&^armImm12 == nw&^armImm12 && tracked&(1<<rn) != 0 &&
			ow&armAddMask == armAdd && nw&armAddMask == armAdd:
			if !sameData(oldPage[rn]+uint64(ow>>10&0xFFF), newPage[rn]+uint64(nw>>10&0xFFF),
				oldData, newData) {
				return false
			}

		case ow&^armImm12 == nw&^armImm12 && tracked&(1<<rn) != 0 &&
			ow&armLdStMask == armLdSt:
			scale, ok := arm64LdStScale(ow)
			if !ok {
				return false
			}
			if !sameData(oldPage[rn]+uint64(ow>>10&0xFFF)<<scale, newPage[rn]+uint64(nw>>10&0xFFF)<<scale,
				oldData, newData) {
				return false
			}

		default:
			// Real change, or an ADRP-based access this fast path
			// cannot resolve.
			return false
		}

		if rd := ow & 0x1F; tracked&(1<<rd) != 0 {
			writes, known := arm64WritesRt(ow)
			if !known {
				return false
			}
			if writes {
				tracked &^= 1 << rd
			}
		}
	}
	// A trailing partial word must match exactly.
	return bytes.Equal(oldCode[n:], newCode[n:])
}

// arm64WritesRt reports whether the full path stops resolving the
// register in bits 4:0 of word: it does so exactly when the
// instruction renders that register as its destination operand. Bits
// 4:0 also hold store sources, branch operands and immediates, which
// leave the register tracked; clearing it there would let a later
// identical access skip the data check. known is false for encodings
// not classified here, and the caller then gives up.
func arm64WritesRt(word uint32) (writes, known bool) {
	switch {
	case word&armBMask == armB, word&armBMask == armBL,
		word&0x7E000000 == 0x34000000, // CBZ/CBNZ
		word&0x7E000000 == 0x36000000, // TBZ/TBNZ
		word&0xFF000010 == 0x54000000, // B.cond
		word&0xFF000000 == 0xD4000000, // SVC, BRK and other exceptions
		word&0xFE000000 == 0xD6000000: // BR, BLR, RET
		return false, true
	case word&0x1C000000 == 0x10000000:
		// Data processing (immediate): ADR, ADD, logical, MOV
		// wide, bitfield and extract all write Rd.
		return true, true
	case word&0x0E000000 == 0x0A000000:
		// Data processing (register) writes Rd, except the
		// flag-setting groups (ADC/SBC/RMIF/SETF and CCMP/CCMN),
		// left unclassified.
		g := word & 0x1FE00000
		return true, g != 0x1A000000 && g != 0x1A400000
	case word&armLdStMask == armLdSt:
		size, opc := word>>30, word>>22&3
		switch {
		case word&armSIMD != 0, opc == 0:
			return false, true // FP/SIMD register or store
		case size == 3 && opc >= 2, size == 2 && opc == 3:
			return false, false // PRFM or unallocated
		}
		return true, true
	case word&0x3B000000 == 0x18000000: // load register (literal)
		if word&armSIMD != 0 {
			return false, true
		}
		return true, word>>30 != 3 // PRFM (literal) unclassified
	}
	return false, false
}

// arm64LdStScale returns the log2 byte scale of the imm12 offset of an
// unsigned-immediate load/store word. FP/SIMD forms (bit 26) take the
// size from bits 31:30 widened by opc bit 23, giving 16 bytes for Q
// registers. ok is false for unallocated encodings, which the full
// path renders as raw bytes.
func arm64LdStScale(word uint32) (scale uint32, ok bool) {
	size, opc := word>>30, word>>22&3
	if word&armSIMD != 0 {
		if opc >= 2 {
			return 4, size == 0
		}
		return size, true
	}
	return size, opc != 3 || size < 2
}

// riscv64 instruction encodings, per the RISC-V ISA manual. The opcode
// occupies bits 6:0, rd bits 11:7, and rs1 bits 19:15.
const (
	rvOpMask = 0x7F
	rvAUIPC  = 0x17
	rvJAL    = 0x6F
	rvLoad   = 0x03 // LB/LH/LW/LD and unsigned variants
	rvStore  = 0x23 // SB/SH/SW/SD
	// ADDI: opcode OP-IMM with funct3 0.
	rvAddiMask = 0x707F
	rvADDI     = 0x13
	rvRdMask   = 0x1F << 7
	rvImmI     = 0xFFF << 20 // I-type immediate: bits 31:20
	rvImmS     = 0xFE00_0F80 // S-type immediate: bits 31:25 and 11:7
)

// relocOnlyRISCV64 walks both bodies word by word, mirroring
// relocOnlyARM64 with riscv64's AUIPC-based address materialization.
// Differing words are accepted only when the difference is confined to
// a field that relocation legitimately changes:
//
//   - JAL displacement, when the target lies outside the function on
//     both sides and both sides resolve to the same symbol at the same
//     offset
//   - the AUIPC upper immediate
//   - the 12-bit immediate of an ADDI, load, or store based on an
//     AUIPC register, when the combined address resolves to the same
//     data symbol and offset on both sides
//
// Anything else — including any other use of an AUIPC-based register,
// whose address semantics this fast path cannot follow — fails,
// leaving the decision to full analysis. The walk steps by instruction
// length: compressed instructions (low bits not 0b11, emitted by Go
// for rva20u64 and later) are 2 bytes. A compressed instruction must
// be identical on both sides and may not appear while a register is
// tracked, since its destination is not decoded here; a compressed
// jump or branch must also stay inside the function.
func relocOnlyRISCV64(oldCode, newCode []byte, oldAddr, newAddr uint64,
	oldSym, newSym SymLookup, oldData, newData DataLookup) bool {
	// tracked marks registers holding an AUIPC-derived address;
	// oldPage and newPage hold that address per side.
	var tracked uint32
	var oldPage, newPage [32]uint64

	for i := 0; i < len(oldCode); {
		if oldCode[i]&3 != 3 || newCode[i]&3 != 3 {
			if i+2 > len(oldCode) || tracked != 0 {
				return false
			}
			oh := binary.LittleEndian.Uint16(oldCode[i:])
			if oh != binary.LittleEndian.Uint16(newCode[i:]) {
				return false
			}
			if off, ok := rvcBranchOffset(oh); ok {
				if t := int64(i) + off; t < 0 || t >= int64(len(oldCode)) {
					return false
				}
			}
			i += 2
			continue
		}
		if i+4 > len(oldCode) {
			return false
		}
		ow := binary.LittleEndian.Uint32(oldCode[i:])
		nw := binary.LittleEndian.Uint32(newCode[i:])
		rs1 := ow >> 15 & 0x1F
		i += 4

		switch {
		case ow&rvOpMask == rvAUIPC && nw&rvOpMask == rvAUIPC && ow&rvRdMask == nw&rvRdMask:
			// X0 is the hardwired zero register: an AUIPC writing it
			// materializes nothing, and instructions reading X0
			// afterwards read a constant zero, not the page.
			if rd := ow >> 7 & 0x1F; rd != 0 {
				oldPage[rd] = auipcTarget(ow, oldAddr+uint64(i-4))
				newPage[rd] = auipcTarget(nw, newAddr+uint64(i-4))
				tracked |= 1 << rd
			}
			continue

		case ow&rvOpMask == rvJAL && nw&rvOpMask == rvJAL && ow&rvRdMask == nw&rvRdMask:
			// Checked before the identical-word shortcut: with the
			// functions at different addresses, an identical
			// displacement reaches a different target, which can
			// resolve to a different symbol per side.
			if !sameBranch(jalTarget(ow, oldAddr, uint64(i-4)), jalTarget(nw, newAddr, uint64(i-4)),
				oldAddr, newAddr, uint64(len(oldCode)), oldSym, newSym) {
				return false
			}

		case ow == nw && tracked&(1<<rs1) == 0:
			// Identical and independent of any page register.

		case ow&^uint32(rvImmI) == nw&^uint32(rvImmI) && tracked&(1<<rs1) != 0 &&
			(ow&rvAddiMask == rvADDI || ow&rvOpMask == rvLoad):
			if !sameData(oldPage[rs1]+immI(ow), newPage[rs1]+immI(nw), oldData, newData) {
				return false
			}

		case ow&^uint32(rvImmS) == nw&^uint32(rvImmS) && tracked&(1<<rs1) != 0 &&
			ow&rvOpMask == rvStore:
			if !sameData(oldPage[rs1]+immS(ow), newPage[rs1]+immS(nw), oldData, newData) {
				return false
			}

		default:
			// Real change, or an AUIPC-based access this fast path
			// cannot resolve.
			return false
		}

		if rd := ow >> 7 & 0x1F; tracked&(1<<rd) != 0 {
			writes, known := rvWritesRd(ow)
			if !known {
				return false
			}
			if writes {
				tracked &^= 1 << rd
			}
		}
	}
	return true
}

// rvcBranchOffset returns the byte offset of a compressed C.J, C.BEQZ
// or C.BNEZ instruction (RV64), relative to its own address.
func rvcBranchOffset(h uint16) (int64, bool) {
	if h&3 != 1 {
		return 0, false
	}
	x := uint32(h)
	switch h >> 13 {
	case 5: // C.J: imm[11|4|9:8|10|6|7|3:1|5] in bits 12:2
		imm := x>>12&1<<11 | x>>11&1<<4 | x>>9&3<<8 | x>>8&1<<10 |
			x>>7&1<<6 | x>>6&1<<7 | x>>3&7<<1 | x>>2&1<<5
		return signExt(imm, 12), true
	case 6, 7: // C.BEQZ, C.BNEZ: imm[8|4:3] in 12:10, imm[7:6|2:1|5] in 6:2
		imm := x>>12&1<<8 | x>>10&3<<3 | x>>5&3<<6 | x>>3&3<<1 | x>>2&1<<5
		return signExt(imm, 9), true
	}
	return 0, false
}

// rvWritesRd reports whether the full path stops resolving the
// register in bits 11:7 of word, which it does when the instruction
// renders it as its destination; see arm64WritesRt. Stores and
// branches keep immediate bits there, and floating-point instructions
// an FP register.
func rvWritesRd(word uint32) (writes, known bool) {
	switch word & rvOpMask {
	case rvStore, 0x27, 0x63, // store, FP store, branch
		0x07, 0x43, 0x47, 0x4B, 0x4F: // FP load, fused multiply-add
		return false, true
	case rvLoad, rvAUIPC, 0x13, 0x1B, 0x33, 0x37, 0x3B: // OP-IMM(-32), OP(-32), LUI
		return true, true
	}
	return false, false
}

// auipcTarget computes the address produced by an AUIPC word at pc:
// pc plus the sign-extended upper immediate shifted left by 12.
func auipcTarget(word uint32, pc uint64) uint64 {
	return pc + uint64(signExt(word>>12, 20)<<12)
}

// jalTarget computes the absolute target of the JAL word at offset
// off. The immediate is a signed 21-bit byte offset stored in the
// scrambled J-type bit order.
func jalTarget(word uint32, funcAddr, off uint64) uint64 {
	imm := word>>31<<20 | word>>12&0xFF<<12 | word>>20&1<<11 | word>>21&0x3FF<<1
	return funcAddr + off + uint64(signExt(imm, 21))
}

// immI extracts the sign-extended I-type immediate of word.
func immI(word uint32) uint64 {
	return uint64(signExt(word>>20, 12))
}

// immS extracts the sign-extended S-type immediate of word.
func immS(word uint32) uint64 {
	return uint64(signExt(word>>25<<5|word>>7&0x1F, 12))
}

// sameData reports whether two addresses render identically under the
// full path's data-reference rules: resolution is trusted only into
// small, precisely-sized, non-marker symbols, where name and offset
// must match; everything else is masked on both sides and therefore
// matches only if both sides are masked.
func sameData(oldAddr, newAddr uint64, oldData, newData DataLookup) bool {
	oldName, oldBase, oldSize := oldData(oldAddr)
	newName, newBase, newSize := newData(newAddr)
	oldMasked := dataMasked(oldName, oldSize)
	newMasked := dataMasked(newName, newSize)
	if oldMasked || newMasked {
		return oldMasked == newMasked
	}
	return oldAddr-oldBase == newAddr-newBase &&
		(oldName == newName || maskGenNumber(oldName) == maskGenNumber(newName))
}

// loong64 instruction encodings, per the LoongArch reference manual.
// Register numbers occupy bits 4:0 (rd) and 9:5 (rj); instructions
// are little-endian 32-bit words.
const (
	loongBMask  = 0xFC000000
	loongB      = 0x50000000 // B offs26
	loongBL     = 0x54000000 // BL offs26
	loongPCMask = 0xFE000000
	loongPCALA  = 0x1A000000 // PCALAU12I si20 in 24:5
	// ADDI.D: si12 in 21:10.
	loongAddMask = 0xFFC00000
	loongAdd     = 0x02C00000
	// Loads and stores with a si12 offset in 21:10 (ld.*, st.*,
	// fld.*, fst.*, preld); the offset is unscaled.
	loongLdStMask = 0xFC000000
	loongLdSt     = 0x28000000
	loongSi12     = 0xFFF << 10
)

// relocOnlyLoong64 walks both bodies word by word, mirroring
// relocOnlyARM64 with PCALAU12I in the role of ADRP. Differing words
// are accepted only when the difference is confined to a field that
// relocation legitimately changes:
//
//   - B/BL displacement, when the target lies outside the function on
//     both sides and both sides resolve to the same symbol at the same
//     offset
//   - the PCALAU12I page immediate
//   - the signed 12-bit immediate of an ADDI.D or load/store based on
//     a PCALAU12I register, when the combined address resolves to the
//     same data symbol and offset on both sides
//
// Anything else — including any other use of a PCALAU12I-based
// register, whose address semantics this fast path cannot follow —
// fails, leaving the decision to full analysis.
func relocOnlyLoong64(oldCode, newCode []byte, oldAddr, newAddr uint64,
	oldSym, newSym SymLookup, oldData, newData DataLookup) bool {
	// tracked marks registers holding a PCALAU12I page address;
	// oldPage and newPage hold that page per side.
	var tracked uint32
	var oldPage, newPage [32]uint64

	n := len(oldCode) &^ 3
	for i := 0; i < n; i += 4 {
		ow := binary.LittleEndian.Uint32(oldCode[i:])
		nw := binary.LittleEndian.Uint32(newCode[i:])
		rj := ow >> 5 & 0x1F

		switch {
		case ow&loongPCMask == loongPCALA && nw&loongPCMask == loongPCALA && ow&0x1F == nw&0x1F:
			// R0 is the hardwired zero register: a PCALAU12I writing
			// it materializes nothing, and instructions reading R0
			// afterwards read a constant zero, not the page.
			if rd := ow & 0x1F; rd != 0 {
				oldPage[rd] = pcalaTarget(ow, oldAddr+uint64(i))
				newPage[rd] = pcalaTarget(nw, newAddr+uint64(i))
				tracked |= 1 << rd
			}
			continue

		case ow&loongBMask == loongB && nw&loongBMask == loongB,
			ow&loongBMask == loongBL && nw&loongBMask == loongBL:
			// Checked before the identical-word shortcut: with the
			// functions at different addresses, an identical
			// displacement reaches a different target, which can
			// resolve to a different symbol per side.
			if !sameBranch(branch26Target(ow, oldAddr, uint64(i)), branch26Target(nw, newAddr, uint64(i)),
				oldAddr, newAddr, uint64(len(oldCode)), oldSym, newSym) {
				return false
			}

		case ow == nw && tracked&(1<<rj) == 0:
			// Identical and independent of any page register.

		case ow&^uint32(loongSi12) == nw&^uint32(loongSi12) && tracked&(1<<rj) != 0 &&
			(ow&loongAddMask == loongAdd || ow&loongLdStMask == loongLdSt && ow>>22&0xF != 11): // not preld
			if !sameData(oldPage[rj]+uint64(signExt(ow>>10&0xFFF, 12)),
				newPage[rj]+uint64(signExt(nw>>10&0xFFF, 12)),
				oldData, newData) {
				return false
			}

		default:
			// Real change, or a PCALAU12I-based access this fast
			// path cannot resolve.
			return false
		}

		if rd := ow & 0x1F; tracked&(1<<rd) != 0 {
			writes, known := loongWritesRd(ow)
			if !known {
				return false
			}
			if writes {
				tracked &^= 1 << rd
			}
		}
	}
	// A trailing partial word must match exactly.
	return bytes.Equal(oldCode[n:], newCode[n:])
}

// loongWritesRd reports whether the full path stops resolving the
// register in bits 4:0 of word, which it does when the instruction
// renders it as its destination; see arm64WritesRt. Stores and
// conditional branches read rd, and B/BL keep offset bits there.
func loongWritesRd(word uint32) (writes, known bool) {
	switch op := word >> 26; {
	case op >= 0x10 && op <= 0x12, // BEQZ, BNEZ, BCEQZ/BCNEZ
		op >= 0x14 && op <= 0x1B: // B, BL, BEQ..BGEU
		return false, true
	case word&loongLdStMask == loongLdSt:
		switch word >> 22 & 0xF {
		case 0, 1, 2, 3, 8, 9, 10: // ld.*
			return true, true
		case 11: // preld
			return false, false
		}
		return false, true // st.*, fld.*, fst.*
	case word>>22 >= 0x008 && word>>22 <= 0x00F, // SLTI..XORI
		word>>25 >= 0x0A && word>>25 <= 0x0F: // LU12I.W..PCADDU18I
		return true, true
	}
	return false, false
}

// pcalaTarget computes the page address produced by a PCALAU12I word
// at pc.
func pcalaTarget(word uint32, pc uint64) uint64 {
	return pc&^0xFFF + uint64(signExt(word>>5&0xFFFFF, 20)<<12)
}

// branch26Target computes the absolute target of the loong64 B/BL
// word at offset off. The signed 26-bit word offset is stored split:
// its low 16 bits in instruction bits 25:10, its high 10 bits in 9:0.
func branch26Target(word uint32, funcAddr, off uint64) uint64 {
	imm := signExt(word&0x3FF<<16|word>>10&0xFFFF, 26)
	return funcAddr + off + uint64(imm*4)
}

// signExt sign-extends the low bits of v.
func signExt(v uint32, bits uint) int64 {
	shift := 64 - bits
	return int64(uint64(v)<<shift) >> shift
}

// adrpTarget computes the page address produced by an ADRP word at pc.
func adrpTarget(word uint32, pc uint64) uint64 {
	immlo := word >> 29 & 3
	immhi := word >> 5 & 0x7FFFF
	return pc&^0xFFF + uint64(signExt(immhi<<2|immlo, 21)<<12)
}

// branchTarget computes the absolute target of the B/BL word at
// offset off. imm26 is a signed word offset from the instruction.
func branchTarget(word uint32, funcAddr, off uint64) uint64 {
	return funcAddr + off + uint64(signExt(word&0x3FFFFFF, 26)*4)
}

// within reports whether addr lies in [base, base+size). Measuring
// the distance avoids wrapping at the top of the address space.
func within(addr, base, size uint64) bool {
	return addr-base < size
}

// sameBranch reports whether a PC-relative branch from the function at
// oldAddr and newAddr, both size bytes long, reaches the same place on
// both sides: an intra-function target at the same offset, or the same
// symbol at the same offset outside the function. An intra-function
// branch that moved is a real change.
func sameBranch(oldTarget, newTarget, oldAddr, newAddr, size uint64, oldSym, newSym SymLookup) bool {
	intraOld := within(oldTarget, oldAddr, size)
	intraNew := within(newTarget, newAddr, size)
	if intraOld || intraNew {
		return intraOld && intraNew && oldTarget-oldAddr == newTarget-newAddr
	}
	oldName, oldBase := oldSym(oldTarget)
	newName, newBase := newSym(newTarget)
	return oldName != "" && oldName == newName && oldTarget-oldBase == newTarget-newBase
}
