package norm

import "encoding/binary"

// relocOnlyARM walks both 32-bit ARM bodies word by word. Differing
// words are accepted only when the difference is confined to a field
// that relocation legitimately changes:
//
//   - B/BL displacement, when the target lies outside the function on
//     both sides (an intra-function branch that changed is real) and
//     both sides resolve to the same symbol at the same offset;
//     identical displacements must also resolve consistently, since
//     they reach different addresses under the two load addresses
//   - a literal-pool word, when both sides resolve to the same data
//     symbol at the same offset; identical pool words must also
//     resolve consistently, since the same address can name different
//     symbols per side
//
// Anything else fails, leaving the decision to full analysis.
//
// The walk assumes ARM-mode code with literal pools inferred from the
// loads, as objfile.Disassemble decodes a section without mapping
// symbols or Thumb functions; Go's linker emits neither. An odd
// address marks Thumb code and fails, but objfile reports function
// addresses with the Thumb bit cleared and does not export its region
// map, so Thumb code from cgo or external linking is not detected.
func relocOnlyARM(oldCode, newCode []byte, oldAddr, newAddr uint64,
	oldSym, newSym SymLookup, oldData, newData DataLookup) bool {
	if oldAddr&1 != 0 || newAddr&1 != 0 {
		return false
	}
	pool := armPool(oldCode)
	n := len(oldCode) &^ 3
	for i := 0; i < n; i += 4 {
		o := binary.LittleEndian.Uint32(oldCode[i:])
		w := binary.LittleEndian.Uint32(newCode[i:])

		switch {
		case pool[i/4]:
			// A pool word holds an absolute constant patched by
			// relocation when it is an address. The loading LDR can
			// render the value as the symbol it starts, by its raw
			// name, so the lookup must agree on both sides.
			if !sameSym(uint64(o), uint64(w), oldSym, newSym) {
				return false
			}
			if o == w {
				if !sameData(uint64(o), uint64(w), oldData, newData) {
					return false // same value, different symbol per side
				}
				continue
			}
			// Differing values must both resolve to the same real data
			// symbol: unresolved values render as raw or masked hex,
			// whose equality this fast path cannot judge without the
			// address ranges of the binaries.
			oldName, oldBase, oldSize := oldData(uint64(o))
			newName, newBase, newSize := newData(uint64(w))
			if dataMasked(oldName, oldSize) || dataMasked(newName, newSize) ||
				maskGenNumber(oldName) != maskGenNumber(newName) ||
				uint64(o)-oldBase != uint64(w)-newBase {
				return false
			}

		case o>>25 == 0x7D || w>>25 == 0x7D:
			// BLX immediate: a PC-relative call into Thumb code, whose
			// target this fast path does not resolve.
			return false

		case armBranch(o) && armBranch(w) && o&0xFF000000 == w&0xFF000000:
			// B/BL with the same condition and link bit. Checked
			// before the identical-word shortcut: with the functions
			// at different addresses, an identical displacement
			// reaches a different target, which can resolve to a
			// different symbol per side.
			oldTarget := armBranchTarget(o, oldAddr, uint64(i))
			newTarget := armBranchTarget(w, newAddr, uint64(i))
			intraOld := within(oldTarget, oldAddr, uint64(len(oldCode)))
			intraNew := within(newTarget, newAddr, uint64(len(oldCode)))
			if intraOld || intraNew {
				if o != w || !intraOld || !intraNew {
					return false // retargeted intra-function branch
				}
				break
			}
			oldName, oldBase := oldSym(oldTarget)
			newName, newBase := newSym(newTarget)
			if oldName == "" || oldName != newName ||
				oldTarget-oldBase != newTarget-newBase {
				return false // different callee
			}

		case o == w:
			// Identical and position-independent.

		default:
			return false
		}
	}
	// A trailing partial word must match exactly.
	for i := n; i < len(oldCode); i++ {
		if oldCode[i] != newCode[i] {
			return false
		}
	}
	return true
}

// armBranch reports whether word encodes a conditional B or BL. The
// cond=0b1111 space (BLX immediate) is excluded.
func armBranch(word uint32) bool {
	return word>>28 != 0xF && word>>25&7 == 5
}

// armBranchTarget computes the absolute target of the B/BL word at
// offset off. imm24 is a signed word offset from pc, which on arm
// reads eight bytes ahead of the instruction.
func armBranchTarget(word uint32, funcAddr, off uint64) uint64 {
	imm := int64(int32(word<<8) >> 8) // sign-extend 24 bits
	return funcAddr + off + 8 + uint64(imm*4)
}

// armPool marks the literal-pool words of ARM-mode code, indexed by
// word: the words read by pc-relative LDR and VLDR loads. It follows
// objfile's inference so both paths split code and data alike: a load
// never marks itself, and among words that load each other, the
// earlier one is kept as code.
func armPool(code []byte) []bool {
	type load struct{ source, target int }
	var loads []load
	n := len(code) / 4
	targets := make([]bool, n)
	for i := range n {
		word := binary.LittleEndian.Uint32(code[4*i:])
		if word>>28 == 0xF { // unconditional space: PLD etc., not a load
			continue
		}
		var off, size int
		switch {
		case word&0x0F7F0000 == 0x051F0000: // LDR Rt, [PC, ±imm12]
			off, size = int(word&0xFFF), 4
		case word&0x0F3F0E00 == 0x0D1F0A00: // VLDR Fd, [PC, ±imm8*4]
			off, size = int(word&0xFF)*4, 4
			if word&0x100 != 0 { // double precision
				size = 8
			}
		default:
			continue
		}
		if word&0x00800000 == 0 { // U bit clear: subtract the offset
			off = -off
		}
		target := 4*i + 8 + off
		for j := 0; j < size; j += 4 {
			// Unaligned targets fall outside the walk's word grid;
			// objfile ignores them too, as its pool is keyed by the
			// offsets it decodes at.
			if p := target + j; p != 4*i && 0 <= p && p+4 <= 4*n && p%4 == 0 {
				loads = append(loads, load{i, p / 4})
				targets[p/4] = true
			}
		}
	}
	// Prefer loads whose sources are unambiguous. For mutually
	// referring words, prefer code at the beginning of the function.
	pool := make([]bool, n)
	for _, l := range loads {
		if !targets[l.source] {
			pool[l.target] = true
		}
	}
	for _, l := range loads {
		if !pool[l.source] && targets[l.target] {
			targets[l.source] = false // committed to code
			pool[l.target] = true
		}
	}
	return pool
}
