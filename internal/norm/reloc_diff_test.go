package norm_test

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"slices"
	"strings"
	"testing"

	"github.com/loov/disasm/objfile"

	"github.com/loov/ixdiff/internal/fndiff"
	"github.com/loov/ixdiff/internal/norm"
)

// image describes one side of a differential case: the function f at
// the start of the text section, other text symbols, and data symbols.
type image struct {
	text  uint64
	funcs []imageSym
	data  []imageSym
	thumb bool // f is a Thumb function (arm only)
}

type imageSym struct {
	name       string
	addr, size uint64
}

// buildELF writes a minimal little-endian ELF executable holding code
// as the function f, so the test can run the same objfile loader,
// symbol lookups and disassembler as the real pipeline.
func buildELF(t *testing.T, arch string, code []byte, img image) []byte {
	t.Helper()
	machine, is64 := map[string]elf.Machine{
		"amd64": elf.EM_X86_64, "386": elf.EM_386, "arm64": elf.EM_AARCH64,
		"arm": elf.EM_ARM, "riscv64": elf.EM_RISCV, "loong64": elf.EM_LOONGARCH,
	}[arch], arch != "386" && arch != "arm"
	if machine == 0 {
		t.Fatalf("no ELF machine for %s", arch)
	}

	textEnd := img.text + uint64(len(code))
	for _, s := range img.funcs {
		textEnd = max(textEnd, s.addr+s.size)
	}
	text := make([]byte, textEnd-img.text)
	copy(text, code)
	var dataAddr, dataEnd uint64
	for i, s := range img.data {
		if i == 0 || s.addr < dataAddr {
			dataAddr = s.addr
		}
		dataEnd = max(dataEnd, s.addr+s.size)
	}

	strtab := []byte{0}
	str := func(tab *[]byte, s string) uint32 {
		off := uint32(len(*tab))
		*tab = append(append(*tab, s...), 0)
		return off
	}
	type symEnt struct {
		name        uint32
		value, size uint64
		info        uint8
		shndx       uint16
	}
	syms := []symEnt{{}}
	addSym := func(s imageSym, typ elf.SymType, shndx uint16) {
		syms = append(syms, symEnt{str(&strtab, s.name), s.addr, s.size,
			uint8(elf.STB_GLOBAL)<<4 | uint8(typ), shndx})
	}
	entry := img.text
	if img.thumb {
		entry |= 1 // the Thumb bit of an arm function symbol
	}
	addSym(imageSym{"f", entry, uint64(len(code))}, elf.STT_FUNC, 1)
	for _, s := range img.funcs {
		addSym(s, elf.STT_FUNC, 1)
	}
	for _, s := range img.data {
		addSym(s, elf.STT_OBJECT, 2)
	}

	// put writes fixed-size ELF structures; with a bytes.Buffer and
	// these types binary.Write cannot fail.
	put := func(buf *bytes.Buffer, v any) {
		if err := binary.Write(buf, binary.LittleEndian, v); err != nil {
			panic(err)
		}
	}
	var symtab bytes.Buffer
	for _, s := range syms {
		if is64 {
			put(&symtab, elf.Sym64{Name: s.name, Info: s.info, Shndx: s.shndx, Value: s.value, Size: s.size})
		} else {
			put(&symtab, elf.Sym32{Name: s.name, Value: uint32(s.value), Size: uint32(s.size), Info: s.info, Shndx: s.shndx})
		}
	}

	shstrtab := []byte{0}
	type section struct {
		name             uint32
		typ              elf.SectionType
		flags            elf.SectionFlag
		addr, off, size  uint64
		link, info, ents uint32
	}
	ehsize, shentsize, symsize := 52, 40, 16
	if is64 {
		ehsize, shentsize, symsize = 64, 64, 24
	}
	off := uint64(ehsize)
	place := func(b []byte) uint64 { o := off; off += uint64(len(b)); return o }
	sections := []section{
		{},
		{str(&shstrtab, ".text"), elf.SHT_PROGBITS, elf.SHF_ALLOC | elf.SHF_EXECINSTR, img.text, place(text), uint64(len(text)), 0, 0, 0},
		{str(&shstrtab, ".bss"), elf.SHT_NOBITS, elf.SHF_ALLOC | elf.SHF_WRITE, dataAddr, off, dataEnd - dataAddr, 0, 0, 0},
		{str(&shstrtab, ".symtab"), elf.SHT_SYMTAB, 0, 0, place(symtab.Bytes()), uint64(symtab.Len()), 4, 1, uint32(symsize)},
		{str(&shstrtab, ".strtab"), elf.SHT_STRTAB, 0, 0, place(strtab), uint64(len(strtab)), 0, 0, 0},
	}
	sections = append(sections, section{str(&shstrtab, ".shstrtab"), elf.SHT_STRTAB, 0, 0, place(shstrtab), uint64(len(shstrtab)), 0, 0, 0})

	var out bytes.Buffer
	ident := [elf.EI_NIDENT]byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS32), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)}
	if is64 {
		ident[elf.EI_CLASS] = byte(elf.ELFCLASS64)
		put(&out, elf.Header64{Ident: ident, Type: uint16(elf.ET_EXEC), Machine: uint16(machine),
			Version: uint32(elf.EV_CURRENT), Shoff: off, Ehsize: uint16(ehsize),
			Shentsize: uint16(shentsize), Shnum: uint16(len(sections)), Shstrndx: uint16(len(sections) - 1)})
	} else {
		put(&out, elf.Header32{Ident: ident, Type: uint16(elf.ET_EXEC), Machine: uint16(machine),
			Version: uint32(elf.EV_CURRENT), Shoff: uint32(off), Ehsize: uint16(ehsize),
			Shentsize: uint16(shentsize), Shnum: uint16(len(sections)), Shstrndx: uint16(len(sections) - 1)})
	}
	out.Write(text)
	out.Write(symtab.Bytes())
	out.Write(strtab)
	out.Write(shstrtab)
	for _, s := range sections {
		if is64 {
			put(&out, elf.Section64{Name: s.name, Type: uint32(s.typ), Flags: uint64(s.flags),
				Addr: s.addr, Off: s.off, Size: s.size, Link: s.link, Info: s.info, Addralign: 1, Entsize: uint64(s.ents)})
		} else {
			put(&out, elf.Section32{Name: s.name, Type: uint32(s.typ), Flags: uint32(s.flags),
				Addr: uint32(s.addr), Off: uint32(s.off), Size: uint32(s.size), Link: s.link, Info: s.info, Addralign: 1, Entsize: s.ents})
		}
	}
	return out.Bytes()
}

// relocOnlyAgrees runs the fast path and the full pipeline on the same
// pair, as ixdiff's analyze does, and fails the test when RelocOnly
// claims noise that the normalized disassembly contradicts.
func relocOnlyAgrees(t *testing.T, arch string, oldCode, newCode []byte, oldImg, newImg image) bool {
	t.Helper()
	open := func(code []byte, img image) (*objfile.Binary, *objfile.Func) {
		b, err := objfile.Parse(buildELF(t, arch, code, img))
		if err != nil {
			t.Fatal(err)
		}
		fn := b.Func("f")
		if fn == nil || !bytes.Equal(fn.Code(), code) {
			t.Fatalf("function f not found intact")
		}
		return b, fn
	}
	ob, of := open(oldCode, oldImg)
	nb, nf := open(newCode, newImg)

	got := norm.RelocOnlyFunc(ob, nb, of, nf)

	oldInsts, err := ob.Disassemble(of)
	if err != nil {
		t.Fatal(err)
	}
	newInsts, err := nb.Disassemble(nf)
	if err != nil {
		t.Fatal(err)
	}
	opts := norm.Options{Arch: arch}
	oldLines, newLines := fndiff.AlignLabels(
		norm.NormalizeLines("f", oldInsts, opts.For(ob)),
		norm.NormalizeLines("f", newInsts, opts.For(nb)))
	if got && !slices.Equal(oldLines, newLines) {
		t.Errorf("RelocOnly = true, but the full path differs:\nold:\n\t%s\nnew:\n\t%s",
			strings.Join(oldLines, "\n\t"), strings.Join(newLines, "\n\t"))
	}
	return got
}

// TestRelocOnly_AgreesWithFullPath checks the RelocOnly contract
// against the real decoders: a true result must mean the normalized
// disassembly of both sides is equal. want records the expected fast
// path result, so the accepting cases also keep the fast path useful.
func TestRelocOnly_AgreesWithFullPath(t *testing.T) {
	le32 := func(ws ...uint32) []byte { return words(ws...) }
	cat := func(bs ...[]byte) []byte { return bytes.Join(bs, nil) }
	sym := func(name string, addr, size uint64) []imageSym { return []imageSym{{name, addr, size}} }

	// Data at the page one function-relative 0x10000 ahead of f, named
	// per side, for the page-pair architectures.
	pageData := func(oldName, newName string) (image, image) {
		return image{text: 0x100000, data: sym(oldName, 0x110000, 64)},
			image{text: 0x200000, data: sym(newName, 0x210000, 64)}
	}

	const (
		arm64Ret   = 0xd65f03c0
		arm64ADRP  = 0x90000080 // ADRP X0, +0x10 pages
		arm64LDR   = 0xF9400801 // LDR X1, [X0, #16]
		arm64STR   = 0xF90007E0 // STR X0, [SP, #8]
		arm64CBZ   = 0xB4000040 // CBZ X0, +8
		arm64MOVZ  = 0xD2800020 // MOVZ X0, #1
		arm64LDR2  = 0xF9400402 // LDR X2, [X0, #8]
		arm64FLDRD = 0xFD400800 // LDR D0, [X0, #16]
		arm64FLDRQ = 0x3DC00800 // LDR Q0, [X0, #32]

		rvRet   = 0x00008067 // JALR X0, (X1)
		rvNop   = 0x00000013
		rvAUIPC = 0x10<<12 | 12<<7 | 0x17                // AUIPC X12, 0x10
		rvLD    = 12<<15 | 3<<12 | 13<<7 | 0x03          // LD X13, 0(X12)
		rvSD    = 11<<20 | 2<<15 | 3<<12 | 12<<7 | 0x23  // SD X11, 12(X2)
		rvBEQ   = 0x00000663                             // BEQ X0, X0, +12
		rvADDI  = 16<<20 | 12<<15 | 12<<7 | 0x13         // ADDI X12, X12, 16
		rvLD2   = 8<<20 | 12<<15 | 3<<12 | 14<<7 | 0x03  // LD X14, 8(X12)
		rvSDsrc = 12<<20 | 2<<15 | 3<<12 | 8<<7 | 0x23   // SD X12, 8(X2)
		rvSW    = 11<<20 | 12<<15 | 2<<12 | 8<<7 | 0x23  // SW X11, 8(X12)
		rvLDsp  = 16<<20 | 2<<15 | 3<<12 | 12<<7 | 0x03  // LD X12, 16(X2)
		rvLDreg = 0<<20 | 12<<15 | 3<<12 | 12<<7 | 0x03  // LD X12, 0(X12)
		rvLDx15 = 24<<20 | 12<<15 | 3<<12 | 15<<7 | 0x03 // LD X15, 24(X12)

		loongRet   = 0x4C000020                       // JIRL R0, R1, 0
		loongPCALA = 0x1A000000 | 0x10<<5 | 12        // PCALAU12I R12, 0x10
		loongLD    = 0x28C00000 | 16<<10 | 12<<5 | 13 // LD.D R13, R12, 16
		loongST    = 0x29C00000 | 8<<10 | 3<<5 | 12   // ST.D R12, R3, 8
		loongBEQ   = 0x58000000 | 2<<10 | 0<<5 | 12   // BEQ R0, R12, +8
		loongORI   = 0x03800000 | 1<<10 | 0<<5 | 12   // ORI R12, R0, 1
		loongLD2   = 0x28C00000 | 8<<10 | 12<<5 | 14  // LD.D R14, R12, 8
		loongADDI  = 0x02C00000 | 16<<10 | 12<<5 | 12 // ADDI.D R12, R12, 16
		loongLDx15 = 0x28C00000 | 24<<10 | 12<<5 | 15 // LD.D R15, R12, 24
	)

	type relocCase struct {
		name           string
		arch           string
		old, new       []byte
		oldImg, newImg image
		want           bool
	}
	var tests []relocCase
	add := func(name, arch string, old, new []byte, oldImg, newImg image, want bool) {
		tests = append(tests, relocCase{name, arch, old, new, oldImg, newImg, want})
	}

	// arm64: a page register stays tracked across instructions that
	// only read it, so a later identical load must still resolve.
	{
		o, n := pageData("pkg.a", "pkg.b")
		same, sameNew := pageData("pkg.a", "pkg.a")
		code := le32(arm64ADRP, arm64LDR, arm64Ret)
		add("arm64 load from a different global", "arm64", code, code, o, n, false)
		add("arm64 load from the same global", "arm64", code, code, same, sameNew, true)
		code = le32(arm64ADRP, arm64STR, arm64LDR, arm64Ret)
		add("arm64 store of page register before load", "arm64", code, code, o, n, false)
		add("arm64 store of page register, same global", "arm64", code, code, same, sameNew, true)
		code = le32(arm64ADRP, arm64CBZ, arm64LDR, arm64Ret)
		add("arm64 cbz on page register before load", "arm64", code, code, o, n, false)
		code = le32(arm64ADRP, arm64LDR, arm64MOVZ, arm64LDR2, arm64Ret)
		add("arm64 page register overwritten", "arm64", code, code, same, sameNew, true)
		code = le32(arm64ADRP, arm64FLDRD, arm64Ret)
		add("arm64 float load from a different global", "arm64", code, code, o, n, false)
		add("arm64 float load from the same global", "arm64", code, code, same, sameNew, true)
		code = le32(arm64ADRP, arm64FLDRQ, arm64Ret)
		add("arm64 vector load from the same global", "arm64", code, code, same, sameNew, true)
		add("arm64 vector load from the same global at a shifted offset", "arm64",
			code, le32(arm64ADRP, arm64FLDRQ+1<<10, arm64Ret),
			image{text: 0x100000, data: sym("pkg.a", 0x110000, 128)},
			image{text: 0x200000, data: sym("pkg.a", 0x210010, 128)}, true)
	}

	// riscv64: store and branch immediates occupy the rd field.
	{
		o, n := pageData("pkg.a", "pkg.b")
		same, sameNew := pageData("pkg.a", "pkg.a")
		code := le32(rvAUIPC, rvLD, rvRet)
		add("riscv64 load from a different global", "riscv64", code, code, o, n, false)
		add("riscv64 load from the same global", "riscv64", code, code, same, sameNew, true)
		code = le32(rvAUIPC, rvSD, rvLD, rvRet)
		add("riscv64 store immediate naming page register", "riscv64", code, code, o, n, false)
		add("riscv64 store immediate naming page register, same global", "riscv64", code, code, same, sameNew, true)
		code = le32(rvAUIPC, rvBEQ, rvLD, rvNop, rvRet)
		add("riscv64 branch immediate naming page register", "riscv64", code, code, o, n, false)
		code = le32(rvAUIPC, rvSDsrc, rvLD, rvRet)
		add("riscv64 store of page register before load", "riscv64", code, code, o, n, false)
		code = le32(rvAUIPC, rvSW, rvLD, rvRet)
		add("riscv64 store through page register before load", "riscv64", code, code, o, n, false)
		code = le32(rvAUIPC, rvLD, rvLDsp, rvLD2, rvRet)
		add("riscv64 page register overwritten", "riscv64", code, code, same, sameNew, true)
		code = le32(rvAUIPC, rvADDI, rvLD2, rvRet)
		add("riscv64 page register advanced by addi", "riscv64", code, code, same, sameNew, true)
		code = le32(rvAUIPC, rvLDreg, rvLDx15, rvRet)
		add("riscv64 page register loaded through itself", "riscv64", code, code, same, sameNew, true)
	}

	// riscv64 compressed code: a 2-byte instruction shifts the 4-byte
	// grid, so a JAL straddles two words and is never resolved.
	{
		u := uint32(0xFFE) // JAL X1 from offset 2 to f+0x1000
		jal := 0x6F | 1<<7 | u>>20&1<<31 | u>>1&0x3FF<<21 | u>>11&1<<20 | u>>12&0xFF<<12
		code := cat([]byte{0x01, 0x00}, le32(jal), []byte{0x01, 0x00, 0x82, 0x80})
		add("riscv64 compressed code with a retargeted call", "riscv64", code, code,
			image{text: 0x10000, funcs: sym("t1", 0x11000, 0x100)},
			image{text: 0x20000, funcs: sym("t2", 0x21000, 0x100)}, false)
	}

	// riscv64 compressed code: Go emits 2-byte instructions on
	// rva20u64, so the walk must step by instruction length.
	{
		u := uint32(0xFFE) // JAL X1 from offset 2 to f+0x1000
		jal := 0x6F | 1<<7 | u>>20&1<<31 | u>>1&0x3FF<<21 | u>>11&1<<20 | u>>12&0xFF<<12
		code := cat([]byte{0x01, 0x00}, le32(jal), []byte{0x01, 0x00, 0x82, 0x80})
		add("riscv64 compressed code with the same callee", "riscv64", code, code,
			image{text: 0x10000, funcs: sym("t1", 0x11000, 0x100)},
			image{text: 0x20000, funcs: sym("t1", 0x21000, 0x100)}, true)

		o, n := pageData("pkg.a", "pkg.b")
		code = cat(le32(rvAUIPC), []byte{0x01, 0x00}, le32(rvLD), []byte{0x82, 0x80})
		add("riscv64 compressed instruction while a page register is tracked", "riscv64", code, code, o, n, false)

		// C.J +0x200 leaves the 8-byte function: the target may differ per side.
		cj := uint16(0xA001 | 1<<10) // C.J with imm[9] set
		code = cat([]byte{byte(cj), byte(cj >> 8)}, []byte{0x01, 0x00, 0x82, 0x80, 0x01, 0x00})
		add("riscv64 compressed jump out of the function", "riscv64", code, code,
			image{text: 0x10000, funcs: sym("t1", 0x11000, 0x100)},
			image{text: 0x20000, funcs: sym("t2", 0x21000, 0x100)}, false)
	}

	// loong64: stores and branches name a source in rd.
	{
		o, n := pageData("pkg.a", "pkg.b")
		same, sameNew := pageData("pkg.a", "pkg.a")
		code := le32(loongPCALA, loongLD, loongRet)
		add("loong64 load from a different global", "loong64", code, code, o, n, false)
		add("loong64 load from the same global", "loong64", code, code, same, sameNew, true)
		code = le32(loongPCALA, loongST, loongLD, loongRet)
		add("loong64 store of page register before load", "loong64", code, code, o, n, false)
		add("loong64 store of page register, same global", "loong64", code, code, same, sameNew, true)
		code = le32(loongPCALA, loongBEQ, loongLD, loongRet)
		add("loong64 branch on page register before load", "loong64", code, code, o, n, false)
		code = le32(loongPCALA, loongLD, loongORI, loongLD2, loongRet)
		add("loong64 page register overwritten", "loong64", code, code, same, sameNew, true)
		code = le32(loongPCALA, loongADDI, loongLDx15, loongRet)
		add("loong64 page register advanced by addi", "loong64", code, code, same, sameNew, true)
	}

	// 386: absolute operands render as symbols, so equal bytes can
	// name different globals.
	{
		o := image{text: 0x10000, data: sym("pkg.a", 0x8100000, 64)}
		n := image{text: 0x20000, data: sym("pkg.b", 0x8100000, 64)}
		same := image{text: 0x20000, data: sym("pkg.a", 0x8100000, 64)}
		for _, c := range []struct {
			name string
			code []byte
		}{
			{"mov from absolute address", []byte{0x8b, 0x05, 0x00, 0x00, 0x10, 0x08, 0xc3}},
			{"mov from absolute address, short form", []byte{0xa1, 0x00, 0x00, 0x10, 0x08, 0xc3}},
			{"mov absolute address immediate", []byte{0xb8, 0x00, 0x00, 0x10, 0x08, 0xc3}},
			{"push absolute address immediate", []byte{0x68, 0x00, 0x00, 0x10, 0x08, 0xc3}},
		} {
			add("386 "+c.name+" naming a different global", "386", c.code, c.code, o, n, false)
			add("386 "+c.name+" naming the same global", "386", c.code, c.code, o, same, true)
		}
	}

	// amd64: x86asm decodes VZEROUPPER one byte too long; both paths
	// correct it and must walk the same stream.
	{
		code := func(rel uint32) []byte {
			return cat([]byte{0xc5, 0xf8, 0x77, 0xe8}, binary.LittleEndian.AppendUint32(nil, rel), []byte{0xc3})
		}
		add("amd64 same callee after vzeroupper", "amd64", code(0xff8), code(0x1ff8),
			image{text: 0x10000, funcs: sym("callee", 0x11000, 0x100)},
			image{text: 0x20000, funcs: sym("callee", 0x22000, 0x100)}, true)
		add("amd64 retargeted call after vzeroupper", "amd64", code(0xff8), code(0xff8),
			image{text: 0x10000, funcs: sym("callee", 0x11000, 0x100)},
			image{text: 0x20000, funcs: sym("callee", 0x22000, 0x100)}, false)
		rip := func(disp uint32) []byte { // MOVQ disp(IP), AX
			return cat([]byte{0x48, 0x8b, 0x05}, binary.LittleEndian.AppendUint32(nil, disp), []byte{0xc3})
		}
		add("amd64 rip-relative load from the same global", "amd64", rip(0x5039), rip(0x6039),
			image{text: 0x10000, data: sym("pkg.a", 0x15000, 0x100)},
			image{text: 0x20000, data: sym("pkg.a", 0x26000, 0x100)}, true)
		add("amd64 rip-relative load from a different global", "amd64", rip(0x5039), rip(0x6039),
			image{text: 0x10000, data: sym("pkg.a", 0x15000, 0x100)},
			image{text: 0x20000, data: sym("pkg.b", 0x26000, 0x100)}, false)
	}

	// arm: literal pool words and BLX.
	{
		const (
			ldrLit = 0xE59F0000 // LDR R0, [PC, #0]: loads the word at +8
			bxLR   = 0xE12FFF1E
		)
		code := le32(ldrLit, bxLR, 0x30000)
		add("arm pool word naming a different function", "arm", code, code,
			image{text: 0x10000, funcs: sym("g1", 0x30000, 0x100)},
			image{text: 0x20000, funcs: sym("g2", 0x30000, 0x100)}, false)
		add("arm pool word naming the same function", "arm", code, code,
			image{text: 0x10000, funcs: sym("g1", 0x30000, 0x100)},
			image{text: 0x20000, funcs: sym("g1", 0x30000, 0x100)}, true)
		add("arm pool words naming renumbered generated symbols", "arm",
			le32(ldrLit, bxLR, 0x40000), le32(ldrLit, bxLR, 0x50000),
			image{text: 0x10000, data: sym("pkg..stmp_1", 0x40000, 16)},
			image{text: 0x20000, data: sym("pkg..stmp_2", 0x50000, 16)}, false)
		add("arm pool words naming the same global", "arm",
			le32(ldrLit, bxLR, 0x40000), le32(ldrLit, bxLR, 0x50000),
			image{text: 0x10000, data: sym("pkg.a", 0x40000, 16)},
			image{text: 0x20000, data: sym("pkg.a", 0x50000, 16)}, true)

		// BLX imm from f+0 to old 0x30000 and new 0x40000.
		blx := uint32(0xFA000000) | (0x30000-0x10008)/4
		code = le32(blx, bxLR)
		add("arm blx naming a different function", "arm", code, code,
			image{text: 0x10000, funcs: sym("t1", 0x30000, 0x100)},
			image{text: 0x20000, funcs: sym("t2", 0x40000, 0x100)}, false)
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := relocOnlyAgrees(t, tt.arch, tt.old, tt.new, tt.oldImg, tt.newImg); got != tt.want {
				t.Errorf("RelocOnly = %v, want %v", got, tt.want)
			}
		})
	}
}
