package norm

import (
	"golang.org/x/arch/x86/x86asm"
)

// relocOnlyX86 decodes both bodies in lockstep and accepts a
// difference only when the decoded instructions are identical except
// for a relocation-bearing field:
//
//   - a PC-relative branch/call displacement whose targets resolve to
//     the same symbol at the same offset on both sides (equal
//     displacements still resolve, since equal bytes at different
//     addresses can reach different symbols)
//   - a RIP-relative memory displacement whose targets resolve to the
//     same symbol at the same offset, or to no symbol on either side
//     (amd64 only; 386 has no IP-relative addressing, so its moved
//     absolute data references fail here and fall back to full
//     analysis)
//
// The sym lookups resolve text and data symbols alike, as for the
// x86asm renderer, so equal absolute operands it renders as symbols
// must also name the same symbol on both sides. Differing immediates,
// registers, or opcodes fail, as does anything that does not decode;
// full analysis then decides. mode is the x86asm decode mode: 64 for
// amd64, 32 for 386.
func relocOnlyX86(oldCode, newCode []byte, oldAddr, newAddr uint64,
	oldSym, newSym SymLookup, mode int) bool {
	off := 0
	for off < len(oldCode) {
		oi, oerr := decodeX86(oldCode[off:], mode)
		ni, nerr := decodeX86(newCode[off:], mode)
		if oerr != nil || nerr != nil || oi.Op == 0 || ni.Op == 0 {
			// Without instruction boundaries the remaining bytes cannot
			// be checked: equal displacements at shifted addresses can
			// reach different symbols, so even an exact byte match
			// proves nothing. Full analysis decides.
			return false
		}
		if oi.Op != ni.Op || oi.Len != ni.Len || oi.Prefix != ni.Prefix {
			return false
		}

		for k := range oi.Args {
			oa, na := oi.Args[k], ni.Args[k]
			if oa == nil || na == nil {
				if oa != na {
					return false
				}
				break
			}
			switch oarg := oa.(type) {
			case x86asm.Rel:
				narg, ok := na.(x86asm.Rel)
				if !ok {
					return false
				}
				end := uint64(off + oi.Len)
				oldTarget := oldAddr + end + uint64(int64(oarg))
				newTarget := newAddr + end + uint64(int64(narg))
				intraOld := within(oldTarget, oldAddr, uint64(len(oldCode)))
				intraNew := within(newTarget, newAddr, uint64(len(oldCode)))
				if intraOld || intraNew {
					// Intra-function branches must agree exactly.
					if oarg != narg || !intraOld || !intraNew {
						return false
					}
					continue
				}
				oldName, oldBase := oldSym(oldTarget)
				newName, newBase := newSym(newTarget)
				if oldName == "" || oldName != newName ||
					oldTarget-oldBase != newTarget-newBase {
					return false // different callee
				}

			case x86asm.Mem:
				narg, ok := na.(x86asm.Mem)
				if !ok {
					return false
				}
				if oarg.Base == x86asm.RIP && narg.Base == x86asm.RIP {
					stripped := oarg
					stripped.Disp = narg.Disp
					if stripped != narg {
						return false
					}
					end := uint64(off + oi.Len)
					oldTarget := oldAddr + end + uint64(oarg.Disp)
					newTarget := newAddr + end + uint64(narg.Disp)
					// The renderer prints the symbol the lookup finds,
					// text or data, by name and offset. When neither
					// side resolves, DataSym (a subset of the lookup)
					// cannot either, and both sides render alike.
					if !sameSym(oldTarget, newTarget, oldSym, newSym) {
						return false
					}
					continue
				}
				if oarg != narg {
					return false
				}
				// x86asm renders an absolute displacement as the
				// symbol it lies in, which can differ per side.
				if oarg.Base == 0 && !sameSym(uint64(oarg.Disp), uint64(oarg.Disp), oldSym, newSym) {
					return false
				}

			case x86asm.Imm:
				if oa != na {
					return false
				}
				// x86asm renders a 32-bit MOV or PUSH immediate as the
				// symbol it lies in, which can differ per side.
				if (oi.Op == x86asm.MOV || oi.Op == x86asm.PUSH) && oi.DataSize == 32 &&
					!sameSym(uint64(oarg), uint64(oarg), oldSym, newSym) {
					return false
				}

			default:
				if oa != na {
					return false
				}
			}
		}
		off += oi.Len
	}
	return true
}

// sameSym reports whether two addresses lie in symbols of the same
// name at the same offset, or in no symbol on either side.
func sameSym(oldAddr, newAddr uint64, oldSym, newSym SymLookup) bool {
	oldName, oldBase := oldSym(oldAddr)
	newName, newBase := newSym(newAddr)
	return oldName == newName && (oldName == "" || oldAddr-oldBase == newAddr-newBase)
}

// decodeX86 decodes one instruction, correcting the length of
// VZEROUPPER and VZEROALL: x86asm decodes them with a ModRM byte they
// do not have, swallowing the first byte of the next instruction (in
// Go's memmove, the F3 prefix of a MOVOU or a whole RET), after which
// the walk is out of step with the real instructions.
func decodeX86(code []byte, mode int) (x86asm.Inst, error) {
	in, err := x86asm.Decode(code, mode)
	if err != nil || (in.Op != x86asm.VZEROUPPER && in.Op != x86asm.VZEROALL) {
		return in, err
	}
	// The instruction is its VEX prefix plus the 0x77 opcode byte.
	switch code[0] {
	case 0xC5:
		in.Len = 3
	case 0xC4:
		in.Len = 4
	default:
		// Prefixed beyond what the correction understands; report it
		// as undecodable so only an exact match is accepted.
		return in, x86asm.ErrUnrecognized
	}
	return in, nil
}
