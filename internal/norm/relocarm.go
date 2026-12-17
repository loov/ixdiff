package norm

import (
	"bytes"
	"encoding/binary"
	"slices"

	"github.com/loov/disasm/objfile"
)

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
// regions are the functions' ARM, Thumb and data regions from
// objfile.Binary.Regions. Both sides must split identically; Thumb code
// is not handled and fails, and data regions are judged as pool words.
func relocOnlyARM(oldCode, newCode []byte, oldAddr, newAddr uint64,
	oldSym, newSym SymLookup, oldData, newData DataLookup,
	oldRegions, newRegions []objfile.Region) bool {
	if !slices.Equal(oldRegions, newRegions) {
		return false
	}
	pool := make([]bool, len(oldCode)/4)
	covered := 0
	for _, r := range oldRegions {
		if r.Off != covered || r.Kind == objfile.RegionThumb {
			return false
		}
		covered += r.Len
		if r.Kind == objfile.RegionData {
			if r.Off%4 != 0 || r.Len%4 != 0 {
				return false
			}
			for i := r.Off / 4; i < (r.Off+r.Len)/4; i++ {
				pool[i] = true
			}
		}
	}
	if covered != len(oldCode) {
		return false
	}
	n := len(oldCode) &^ 3
	for i := 0; i < n; i += 4 {
		ow := binary.LittleEndian.Uint32(oldCode[i:])
		nw := binary.LittleEndian.Uint32(newCode[i:])

		switch {
		case pool[i/4]:
			// A pool word holds an absolute constant patched by
			// relocation when it is an address. The loading LDR can
			// render the value as the symbol it starts, by its raw
			// name, so the lookup must agree on both sides.
			if !sameSym(uint64(ow), uint64(nw), oldSym, newSym) {
				return false
			}
			if ow == nw {
				if !sameData(uint64(ow), uint64(nw), oldData, newData) {
					return false // same value, different symbol per side
				}
				continue
			}
			// Differing values must both resolve to the same real data
			// symbol: unresolved values render as raw or masked hex,
			// whose equality this fast path cannot judge without the
			// address ranges of the binaries.
			// sameData then rules out a masked new side.
			name, _, size := oldData(uint64(ow))
			if dataMasked(name, size) || !sameData(uint64(ow), uint64(nw), oldData, newData) {
				return false
			}

		case ow>>25 == 0x7D || nw>>25 == 0x7D:
			// BLX immediate: a PC-relative call into Thumb code, whose
			// target this fast path does not resolve.
			return false

		case armBranch(ow) && armBranch(nw) && ow&0xFF000000 == nw&0xFF000000:
			// B/BL with the same condition and link bit. Checked
			// before the identical-word shortcut: with the functions
			// at different addresses, an identical displacement
			// reaches a different target, which can resolve to a
			// different symbol per side.
			if !sameBranch(armBranchTarget(ow, oldAddr, uint64(i)), armBranchTarget(nw, newAddr, uint64(i)),
				oldAddr, newAddr, uint64(len(oldCode)), oldSym, newSym) {
				return false
			}

		case ow == nw:
			// Identical and position-independent.

		default:
			return false
		}
	}
	// A trailing partial word must match exactly.
	return bytes.Equal(oldCode[n:], newCode[n:])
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
	return funcAddr + off + 8 + uint64(signExt(word&0xFFFFFF, 24)*4)
}
