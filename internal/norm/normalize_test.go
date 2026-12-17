package norm_test

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/loov/disasm/objfile"
	"golang.org/x/arch/s390x/s390xasm"

	"github.com/loov/ixdiff/internal/norm"
	"github.com/loov/ixdiff/internal/testbin"
)

func TestNormalize_RewritesUnstableOperands(t *testing.T) {
	insts := []norm.Inst{
		{Addr: 0x1000, Len: 4, Op: "CMP", Text: "CMPQ SP, 0x10(R14)"},
		{Addr: 0x1004, Len: 6, Op: "JBE", Text: "JBE 0x1020"},
		{Addr: 0x100a, Len: 7, Op: "MOV", Text: "MOVQ 0xe592f(IP), CX"},
		{Addr: 0x1011, Len: 5, Op: "CALL", Text: "CALL runtime.makeslice(SB)"},
		{Addr: 0x1016, Len: 5, Op: "MOV", Text: "MOVL $0x1, DI"},
		{Addr: 0x101b, Len: 5, Op: "JMP", Text: "JMP main.f(SB)"},
		{Addr: 0x1020, Len: 1, Op: "RET", Text: "RET"},
	}
	want := []string{
		"CMPQ SP, 0x10(R14)",         // register displacement kept
		"JBE L2",                     // branch -> label of RET
		"MOVQ <data>(IP), CX",        // data ref masked
		"CALL runtime.makeslice(SB)", // symbolized call kept
		"MOVL $0x1, DI",              // immediate kept
		"JMP L1",                     // self-reference -> entry label
		"RET",
	}
	got := norm.Normalize("main.f", insts, norm.Options{})
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Normalize mismatch (-want +got):\n%s", diff)
	}
}

func TestNormalize_ARM64Operands(t *testing.T) {
	insts := []norm.Inst{
		{Addr: 0x2000, Len: 4, Op: "ADRP", Text: "ADRP 933888(PC), R27"},
		{Addr: 0x2004, Len: 4, Op: "BLS", Text: "BLS 2(PC)"},
		{Addr: 0x2008, Len: 4, Op: "MOVD", Text: "MOVD $42, R0"},
		{Addr: 0x200c, Len: 4, Op: "RET", Text: "RET"},
	}
	want := []string{
		"ADRP <page>(PC), R27",
		"BLS L1",
		"MOVD $42, R0",
		"RET",
	}
	got := norm.Normalize("main.f", insts, norm.Options{})
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Normalize mismatch (-want +got):\n%s", diff)
	}
}

// TestNormalize_ARM64ADRMasked pins that ADR is exempt from branch
// label math: like ADRP, the renderer prints its raw byte offset, so
// scaling it by the instruction length would mislabel an address
// materialization as a branch to whatever instruction the bogus target
// hits (here 2*4 bytes ahead, the RET).
func TestNormalize_ARM64ADRMasked(t *testing.T) {
	insts := []norm.Inst{
		{Addr: 0x2000, Len: 4, Op: "ADR", Text: "ADR 2(PC), R2"},
		{Addr: 0x2004, Len: 4, Op: "MOVD", Text: "MOVD $42, R0"},
		{Addr: 0x2008, Len: 4, Op: "RET", Text: "RET"},
	}
	want := []string{
		"ADR <addr>(PC), R2",
		"MOVD $42, R0",
		"RET",
	}
	got := norm.Normalize("main.f", insts, norm.Options{})
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Normalize mismatch (-want +got):\n%s", diff)
	}
}

// TestNormalize_PPC64Operands covers the ppc64 absolute-address
// materialization pair: the ADDIS $0 upper half is masked as <hi> and
// the follow-up low 16 bits on the same register as <lo>,
// while unrelated immediates and displacements are kept.
func TestNormalize_PPC64Operands(t *testing.T) {
	insts := []norm.Inst{
		{Addr: 0x1000, Len: 4, Op: "ADDIS", Text: "ADDIS $0,$26,R5"},
		{Addr: 0x1004, Len: 4, Op: "MOVD", Text: "MOVD -21896(R5),R5"},
		{Addr: 0x1008, Len: 4, Op: "ADDIS", Text: "ADDIS $0,$13,R3"},
		{Addr: 0x100c, Len: 4, Op: "ADD", Text: "ADD R3,$-22976,R3"},
		{Addr: 0x1010, Len: 4, Op: "ADD", Text: "ADD R1,$80,R4"},
		{Addr: 0x1014, Len: 4, Op: "BLT", Text: "BLT 0x1000"},
		{Addr: 0x1018, Len: 4, Op: "RET", Text: "RET"},
	}
	want := []string{
		"ADDIS $0, <hi>, R5",
		"MOVD <lo>(R5), R5", // low half of an ADDIS'd address
		"ADDIS $0, <hi>, R3",
		"ADD R3, $<lo>, R3", // ADD completing the pair
		"ADD R1, $80, R4",   // untracked base register kept
		"BLT L1",
		"RET",
	}
	got := norm.Normalize("main.f", insts, norm.Options{})
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Normalize mismatch (-want +got):\n%s", diff)
	}
}

func TestNormalize_RISCV64Operands(t *testing.T) {
	insts := []norm.Inst{
		{Addr: 0x2000, Len: 4, Op: "AUIPC", Text: "AUIPC $228, X5"},
		{Addr: 0x2004, Len: 4, Op: "MOV", Text: "MOV 16(X5), X10"},
		{Addr: 0x2008, Len: 4, Op: "ADDI", Text: "ADDI $-192, X5, X7"},
		{Addr: 0x200c, Len: 4, Op: "MOV", Text: "MOV X5, X8"},
		{Addr: 0x2010, Len: 4, Op: "MOV", Text: "MOV X9, X11"},
		{Addr: 0x2014, Len: 4, Op: "BNE", Text: "BNE X6, X7, 2(PC)"},
		{Addr: 0x2018, Len: 4, Op: "MOV", Text: "MOV $42, X10"},
		{Addr: 0x201c, Len: 4, Op: "JALR", Text: "RET"},
	}
	want := []string{
		"AUIPC $<page>, X5",  // upper immediate masked
		"MOV <lo>(X5), X10",  // load off the AUIPC'd register masked
		"ADDI $<lo>, X5, X7", // low immediate completing the pair masked
		"ADDI $<lo>, X5, X8", // MOV rendering of the $0 completion
		"MOV X9, X11",        // ordinary register move kept
		"BNE X6, X7, L1",     // branch -> label of RET
		"MOV $42, X10",       // plain immediate kept
		"RET",
	}
	got := norm.Normalize("main.f", insts, norm.Options{})
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Normalize mismatch (-want +got):\n%s", diff)
	}
}

func TestNormalize_Loong64Operands(t *testing.T) {
	insts := []norm.Inst{
		{Addr: 0x2000, Len: 4, Op: "PCALAU12I", Text: "PCALAU12I $247, R30"},
		{Addr: 0x2004, Len: 4, Op: "LD.D", Text: "MOVV -1464(R30), R6"},
		{Addr: 0x2008, Len: 4, Op: "PCALAU12I", Text: "PCALAU12I $22, R4"},
		{Addr: 0x200c, Len: 4, Op: "ADDI.D", Text: "ADDV $1952, R4"},
		{Addr: 0x2010, Len: 4, Op: "BEQ", Text: "BEQ R20, 2(PC)"},
		{Addr: 0x2014, Len: 4, Op: "ADDI.D", Text: "ADDV $8, R8, R4"},
		{Addr: 0x2018, Len: 4, Op: "JIRL", Text: "RET"},
	}
	want := []string{
		"PCALAU12I $<page>, R30",
		"MOVV <lo>(R30), R6", // load off a page register masked
		"PCALAU12I $<page>, R4",
		"ADDV $<lo>, R4", // two-operand add completing the pair
		"BEQ R20, L1",
		"ADDV $8, R8, R4", // ordinary add kept
		"RET",
	}
	got := norm.Normalize("main.f", insts, norm.Options{})
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Normalize mismatch (-want +got):\n%s", diff)
	}
}

func TestNormalize_ARMOperands(t *testing.T) {
	insts := []norm.Inst{
		{Addr: 0x3000, Len: 4, Op: "LDR", Text: "MOVW 0x8(R15), R0"},
		{Addr: 0x3004, Len: 4, Op: "B", Text: "B 0x3014"},
		{Addr: 0x3008, Len: 4, Op: "BL", Text: "BL runtime.makeslice(SB)"},
		{Addr: 0x300c, Len: 4, Op: "WORD", Text: "WORD $0x4a2c40"},
		{Addr: 0x3010, Len: 4, Op: "WORD", Text: "WORD $0x2a"},
		{Addr: 0x3014, Len: 4, Op: "BX", Text: "BX R14"},
	}
	isAddr := func(v uint64) bool { return v >= 0x400000 && v < 0x500000 }
	want := []string{
		"MOVW 0x8(R15), R0",        // pc-relative pool load kept
		"B L1",                     // branch -> label of BX
		"BL runtime.makeslice(SB)", // symbolized call kept
		"WORD $<addr>",             // address-valued pool word masked
		"WORD $0x2a",               // constant pool word kept
		"BX R14",
	}
	got := norm.Normalize("main.f", insts, norm.Options{IsAddr: isAddr})
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Normalize mismatch (-want +got):\n%s", diff)
	}
}

// TestNormalize_386Operands covers the 386 forms of address operands.
// 386 has no IP-relative addressing: globals are reached through
// absolute address immediates and absolute memory operands, both of
// which shift whenever data moves and are masked, while plain
// constants and branches keep the shared x86 treatment. The operand
// texts are real x86asm GoSyntax mode-32 renderings.
func TestNormalize_386Operands(t *testing.T) {
	insts := []norm.Inst{
		{Addr: 0x1000, Len: 5, Op: "MOV", Text: "MOVL $0x4a2c40, AX"},
		{Addr: 0x1005, Len: 5, Op: "MOV", Text: "MOVL $0x1, DI"},
		{Addr: 0x100a, Len: 5, Op: "MOV", Text: "MOVL 0x4a2c40, AX"},
		{Addr: 0x100f, Len: 6, Op: "LEA", Text: "LEAL 0x4a2c40, AX"},
		{Addr: 0x1015, Len: 2, Op: "JBE", Text: "JBE 0x1018"},
		{Addr: 0x1017, Len: 1, Op: "NOP", Text: "NOPL"},
		{Addr: 0x1018, Len: 1, Op: "RET", Text: "RET"},
	}
	isAddr := func(v uint64) bool { return v >= 0x400000 && v < 0x500000 }
	want := []string{
		"MOVL $<addr>, AX", // address immediate masked via IsAddr
		"MOVL $0x1, DI",    // plain constant kept
		"MOVL <addr>, AX",  // absolute memory operand masked
		"LEAL <addr>, AX",  // absolute address materialization masked
		"JBE L1",           // branch -> label of RET
		"NOPL",
		"RET",
	}
	got := norm.Normalize("main.f", insts, norm.Options{IsAddr: isAddr})
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Normalize mismatch (-want +got):\n%s", diff)
	}
}

// TestNormalize_LabelsStableUnderInsertion checks that inserting an
// instruction that is not a branch target does not renumber labels:
// numbering follows target order, not instruction index.
func TestNormalize_LabelsStableUnderInsertion(t *testing.T) {
	base := []norm.Inst{
		{Addr: 0x1000, Len: 2, Op: "JBE", Text: "JBE 0x1008"},
		{Addr: 0x1002, Len: 5, Op: "MOV", Text: "MOVL $0x1, DI"},
		{Addr: 0x1007, Len: 1, Op: "NOP", Text: "NOPL"},
		{Addr: 0x1008, Len: 1, Op: "RET", Text: "RET"},
	}
	inserted := []norm.Inst{
		{Addr: 0x1000, Len: 2, Op: "JBE", Text: "JBE 0x100d"},
		{Addr: 0x1002, Len: 5, Op: "MOV", Text: "MOVL $0x1, DI"},
		{Addr: 0x1007, Len: 5, Op: "MOV", Text: "MOVL $0x2, SI"}, // new
		{Addr: 0x100c, Len: 1, Op: "NOP", Text: "NOPL"},
		{Addr: 0x100d, Len: 1, Op: "RET", Text: "RET"},
	}
	a := norm.Normalize("main.f", base, norm.Options{})
	b := norm.Normalize("main.f", inserted, norm.Options{})
	if a[0] != "JBE L1" || b[0] != "JBE L1" {
		t.Errorf("branch labels differ despite unchanged structure: %q vs %q", a[0], b[0])
	}
}

func TestNormalize_MasksAddressImmediates(t *testing.T) {
	insts := []norm.Inst{
		{Addr: 0x1000, Len: 7, Op: "MOV", Text: "MOVQ $0x4a2c40, AX"},
		{Addr: 0x1007, Len: 5, Op: "MOV", Text: "MOVL $0x1, DI"},
		{Addr: 0x100c, Len: 5, Op: "MOV", Text: "MOVL $0x4a2c40, SI"},
	}
	isAddr := func(v uint64) bool { return v >= 0x400000 && v < 0x500000 }

	got := norm.Normalize("main.f", insts, norm.Options{IsAddr: isAddr})
	want := []string{
		"MOVQ $<addr>, AX", // rodata pointer masked
		"MOVL $0x1, DI",    // small constant kept
		"MOVL $<addr>, SI",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("IsAddr mismatch (-want +got):\n%s", diff)
	}

	plain := norm.Normalize("main.f", insts, norm.Options{})
	for i, in := range insts {
		if plain[i] != in.Text {
			t.Errorf("without IsAddr rewrote %q to %q", in.Text, plain[i])
		}
	}
}

func TestNormalize_S390XOperands(t *testing.T) {
	insts := []norm.Inst{
		{Addr: 0x2000, Len: 6, Op: "MOVD", Text: "MOVD 100(PC), R1"}, // larl of far data
		{Addr: 0x2006, Len: 4, Op: "BNE", Text: "BNE 2(PC)"},         // offset in 4-byte units
		{Addr: 0x200a, Len: 4, Op: "MOVB", Text: "MOVB $1, R2"},
		{Addr: 0x200e, Len: 6, Op: "BRC", Text: "BRC $7, 1(PC)"}, // offset in 6-byte units
		{Addr: 0x2014, Len: 2, Op: "RET", Text: "RET"},
	}
	want := []string{
		"MOVD <addr>(PC), R1",
		"BNE L1",
		"MOVB $1, R2",
		"BRC $7, L2",
		"RET",
	}
	got := norm.Normalize("main.f", insts, norm.Options{})
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Normalize mismatch (-want +got):\n%s", diff)
	}
}

func TestNormalize_MaskSP(t *testing.T) {
	insts := []norm.Inst{
		{Addr: 0x1000, Len: 7, Op: "SUB", Text: "SUBQ $0x330, SP"},
		{Addr: 0x1007, Len: 8, Op: "MOV", Text: "MOVQ R11, 0x390(SP)"},
		{Addr: 0x100f, Len: 4, Op: "MOVD", Text: "MOVD.W R30, -112(RSP)"},
		{Addr: 0x1013, Len: 4, Op: "CMP", Text: "CMPQ SP, 0x10(R14)"},
		{Addr: 0x1017, Len: 4, Op: "MOV", Text: "MOV X1, 16(X2)"},
	}

	masked := norm.Normalize("main.f", insts, norm.Options{MaskSP: true})
	want := []string{
		"SUBQ $0x330, SP",       // frame-size immediate kept
		"MOVQ R11, <sp>(SP)",    // amd64 hex displacement masked
		"MOVD.W R30, <sp>(RSP)", // arm64 decimal displacement masked
		"CMPQ SP, 0x10(R14)",    // non-SP displacement kept
		"MOV X1, <sp>(X2)",      // riscv64 stack-pointer displacement masked
	}
	if diff := cmp.Diff(want, masked); diff != "" {
		t.Errorf("MaskSP on mismatch (-want +got):\n%s", diff)
	}

	plain := norm.Normalize("main.f", insts, norm.Options{})
	for i, in := range insts {
		if plain[i] != in.Text {
			t.Errorf("MaskSP off rewrote %q to %q", in.Text, plain[i])
		}
	}
}

// TestNormalize_MaskSP_PerArch checks the arch-selected stack-pointer
// patterns against operands taken from real GoSyntax output: the
// stack displacement masks while a displacement off a general register
// passes through.
func TestNormalize_MaskSP_PerArch(t *testing.T) {
	tests := []struct {
		arch string
		in   []string
		want []string
	}{
		{"amd64",
			[]string{"MOVQ R11, 0x390(SP)", "CMPQ SP, 0x10(R14)"},
			[]string{"MOVQ R11, <sp>(SP)", "CMPQ SP, 0x10(R14)"}},
		{"386",
			[]string{"MOVL DX, 0x20(SP)", "MOVL AX, 0(SP)", "CMPL SP, 0x8(CX)"},
			[]string{"MOVL DX, <sp>(SP)", "MOVL AX, <sp>(SP)", "CMPL SP, 0x8(CX)"}},
		{"arm64",
			[]string{"MOVD.W R30, -112(RSP)", "MOVD 48(RSP), R2", "MOVD 16(R28), R16"},
			[]string{"MOVD.W R30, <sp>(RSP)", "MOVD <sp>(RSP), R2", "MOVD 16(R28), R16"}},
		{"arm",
			[]string{"MOVW.W R14, -0x50(R13)", "MOVW R2, 0x24(R13)", "MOVW 0x8(R10), R1"},
			[]string{"MOVW.W R14, <sp>(R13)", "MOVW R2, <sp>(R13)", "MOVW 0x8(R10), R1"}},
		{"riscv64",
			[]string{"MOV X1, -104(X2)", "MOV X1, (X2)", "MOV 16(X27), X6"},
			[]string{"MOV X1, <sp>(X2)", "MOV X1, <sp>(X2)", "MOV 16(X27), X6"}},
		{"ppc64",
			[]string{"MOVDU R31,-128(R1)", "MOVD 72(R1),R5", "MOVD 16(R30),R22"},
			[]string{"MOVDU R31, <sp>(R1)", "MOVD <sp>(R1), R5", "MOVD 16(R30), R22"}},
		{"ppc64le",
			[]string{"MOVD R0,80(R1)", "MOVD 16(R30),R22"},
			[]string{"MOVD R0, <sp>(R1)", "MOVD 16(R30), R22"}},
		{"loong64",
			[]string{"MOVV R1, -104(R3)", "MOVV 48(R3), R6", "MOVV 16(R22), R20"},
			[]string{"MOVV R1, <sp>(R3)", "MOVV <sp>(R3), R6", "MOVV 16(R22), R20"}},
		{"s390x",
			[]string{"MOVD R14, -104(R15)", "MOVD -104(R0)(R15*1), R15", "MOVD 56(R0)(R15*1), R1", "MOVD 16(R13), R10"},
			[]string{"MOVD R14, <sp>(R15)", "MOVD <sp>(R0)(R15*1), R15", "MOVD <sp>(R0)(R15*1), R1", "MOVD 16(R13), R10"}},
	}
	for _, tt := range tests {
		t.Run(tt.arch, func(t *testing.T) {
			insts := make([]norm.Inst, len(tt.in))
			for i, text := range tt.in {
				op, _, _ := strings.Cut(text, " ")
				insts[i] = norm.Inst{Addr: 0x1000 + uint64(i*4), Len: 4, Op: op, Text: text}
			}
			got := norm.Normalize("main.f", insts, norm.Options{MaskSP: true, Arch: tt.arch})
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("MaskSP mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

// TestNormalize_ResolvesDataSymbols checks against real binaries that
// data references render as symbol+offset on every architecture with a
// resolvable form: the amd64 IP-relative operand and the pair-based
// forms (which also validates the page computations against GoSyntax
// output).
func TestNormalize_ResolvesDataSymbols(t *testing.T) {
	// main.main reads len(os.Args): the slice length lives one pointer
	// past the os.Args base.
	// 386 is absent deliberately: its os.Args read is an absolute
	// memory operand (MOVL 0x81b1b4c, CX), which normalize masks as
	// <addr> without consulting DataSym; see TestNormalize_386Operands.
	tests := []struct {
		arch string
		want string
	}{
		{"amd64", "os.Args+8"},
		{"arm64", "os.Args+8"},
		{"arm", "os.Args+4"},
		{"riscv64", "os.Args+8"},
		{"loong64", "os.Args+8"},
		{"ppc64", "os.Args+8"},
		{"ppc64le", "os.Args+8"},
	}
	for _, tt := range tests {
		t.Run(tt.arch, func(t *testing.T) {
			bin := open(t, testbin.Build(t, testbin.Config{GOOS: "linux", GOARCH: tt.arch}))
			fn := bin.Func("main.main")
			if fn == nil {
				t.Fatal("main.main not found")
			}
			insts, err := bin.Disassemble(fn)
			if err != nil {
				t.Fatalf("Disassemble: %v", err)
			}
			lines := norm.Normalize(fn.Name, insts,
				norm.Options{IsAddr: bin.Contains, DataSym: bin.DataSym})
			joined := strings.Join(lines, "\n")
			if !strings.Contains(joined, tt.want) {
				t.Errorf("expected %s data reference in main.main:\n%s", tt.want, joined)
			}
		})
	}
}

// TestNormalize_StableAcrossLayoutShifts is the property the whole
// tool depends on: a function whose source did not change must
// normalize identically even when everything around it moved. Building
// with the pad tag adds a file that shifts symbol addresses without
// changing function bodies.
func TestNormalize_StableAcrossLayoutShifts(t *testing.T) {
	for _, cfg := range []testbin.Config{
		{GOOS: "linux", GOARCH: "amd64"},
		{GOOS: "linux", GOARCH: "386"},
		{GOOS: "linux", GOARCH: "arm64"},
		{GOOS: "linux", GOARCH: "arm"},
		{GOOS: "linux", GOARCH: "riscv64"},
		{GOOS: "linux", GOARCH: "loong64"},
		{GOOS: "linux", GOARCH: "s390x"},
		{GOOS: "linux", GOARCH: "ppc64"},
		{GOOS: "linux", GOARCH: "ppc64le"},
		{GOOS: "wasip1", GOARCH: "wasm"},
	} {
		t.Run(cfg.GOARCH, func(t *testing.T) {
			padded := cfg
			padded.Tags = "pad"
			pathA := testbin.Build(t, cfg)
			pathB := testbin.Build(t, padded)

			binA, binB := open(t, pathA), open(t, pathB)

			const name = "main.main"
			a, b := binA.Func(name), binB.Func(name)
			if a == nil || b == nil {
				t.Fatalf("%s not found in both binaries", name)
			}
			if a.Addr == b.Addr {
				t.Fatal("padding did not shift the layout, test would be vacuous")
			}

			la := normalized(t, binA, a)
			lb := normalized(t, binB, b)
			if diff := cmp.Diff(la, lb); diff != "" {
				t.Errorf("normalized %s differs across layouts (-a +b):\n%s", name, diff)
			}
		})
	}
}

func open(t *testing.T, path string) *objfile.Binary {
	t.Helper()
	bin, err := objfile.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = bin.Close() })
	return bin
}

func normalized(t *testing.T, bin *objfile.Binary, fn *objfile.Func) []string {
	t.Helper()
	insts, err := bin.Disassemble(fn)
	if err != nil {
		t.Fatalf("Disassemble: %v", err)
	}
	// DataSym matters: production analysis always sets it, so the
	// stability property must hold with symbol resolution enabled.
	return norm.Normalize(fn.Name, insts, norm.Options{IsAddr: bin.Contains, DataSym: bin.DataSym})
}

// decodeS390X decodes code at addr with the real s390x renderer, so the
// test sees the truncated off(PC) form production sees. Ref is left
// unset, as for a binary without layout.
func decodeS390X(t *testing.T, addr uint64, code []byte) []norm.Inst {
	t.Helper()
	var insts []norm.Inst
	for len(code) > 0 {
		in, err := s390xasm.Decode(code)
		if err != nil {
			t.Fatalf("decode at %#x: %v", addr, err)
		}
		text := s390xasm.GoSyntax(in, addr, func(uint64) (string, uint64) { return "", 0 })
		op, _, _ := strings.Cut(text, " ")
		insts = append(insts, norm.Inst{Addr: addr, Len: in.Len, Op: op, Text: text})
		code, addr = code[in.Len:], addr+uint64(in.Len)
	}
	return insts
}

// TestNormalize_S390XTruncatedOffset pins the s390x off(PC) rounding:
// the renderer divides the byte offset by the instruction length with
// truncation, so the rendered offset only bounds the target. The exact
// target comes from Inst.Ref; without it, a window holding several
// instruction starts must not guess.
func TestNormalize_S390XTruncatedOffset(t *testing.T) {
	insts := decodeS390X(t, 0x100, []byte{
		0xa7, 0x84, 0x00, 0x05, // 0x100 BRC $8, +10 bytes: renders BEQ 2(PC)
		0x18, 0x12, // 0x104 LR
		0x18, 0x12, // 0x106 LR
		0x18, 0x12, // 0x108 LR, where 2*4 bytes points
		0x07, 0xfe, // 0x10a RET, the real target
	})
	if insts[0].Text != "BEQ 2(PC)" {
		t.Fatalf("renderer changed: got %q", insts[0].Text)
	}

	got := norm.NormalizeLines("main.f", insts, norm.Options{})
	if got[0].Target != -1 || got[0].Text != "BEQ <addr>(PC)" {
		t.Errorf("ambiguous offset without Ref: got %+v, want masked", got[0])
	}

	insts[0].Ref, insts[0].HasRef = 0x10a, true
	got = norm.NormalizeLines("main.f", insts, norm.Options{})
	if got[0].Target != 4 {
		t.Errorf("with Ref: target = %d, want 4 (the RET)", got[0].Target)
	}
}

// TestNormalize_PairTrackingClearedOnWrite checks that a register
// holding a partial address stops being tracked once any instruction
// overwrites it, not only when it is the last operand; otherwise an
// ordinary field offset off the reloaded register would be masked.
func TestNormalize_PairTrackingClearedOnWrite(t *testing.T) {
	tests := []struct {
		name string
		mid  norm.Inst
		want string
	}{
		{"untouched", norm.Inst{Op: "MOVD", Text: "MOVD R7, R8"}, "MOVD <lo>(R1), R4"},
		{"load pair", norm.Inst{Op: "LDP", Text: "LDP (R3), (R1, R2)"}, "MOVD 24(R1), R4"},
		{"post-index", norm.Inst{Op: "LDR", Text: "MOVD.P 8(R1), R5"}, "MOVD 24(R1), R4"},
		{"pre-index", norm.Inst{Op: "STR", Text: "MOVD.W R5, 8(R1)"}, "MOVD 24(R1), R4"},
		{"call", norm.Inst{Op: "BL", Text: "CALL runtime.f(SB)", Call: true}, "MOVD 24(R1), R4"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.mid.Addr, tt.mid.Len = 0x2004, 4
			insts := []norm.Inst{
				{Addr: 0x2000, Len: 4, Op: "ADRP", Text: "ADRP 4096(PC), R1"},
				tt.mid,
				{Addr: 0x2008, Len: 4, Op: "LDR", Text: "MOVD 24(R1), R4"},
			}
			got := norm.Normalize("main.f", insts, norm.Options{})
			if got[2] != tt.want {
				t.Errorf("after %q: got %q, want %q", tt.mid.Text, got[2], tt.want)
			}
		})
	}

	// ppc64 update forms write the base register back.
	insts := []norm.Inst{
		{Addr: 0x1000, Len: 4, Op: "ADDIS", Text: "ADDIS $0,$26,R5"},
		{Addr: 0x1004, Len: 4, Op: "MOVDU", Text: "MOVDU R6,8(R5)"},
		{Addr: 0x1008, Len: 4, Op: "MOVD", Text: "MOVD 16(R5),R7"},
	}
	if got := norm.Normalize("main.f", insts, norm.Options{}); got[2] != "MOVD 16(R5), R7" {
		t.Errorf("after MOVDU: got %q, want MOVD 16(R5), R7", got[2])
	}
}

// TestNormalize_SelfReference checks which references to the function's
// own symbol become labels: jumps and references into the body do,
// while a recursive call or an address load of the entry stay named.
func TestNormalize_SelfReference(t *testing.T) {
	insts := []norm.Inst{
		{Addr: 0x1000, Len: 5, Op: "CALL", Text: "CALL main.f(SB)", Call: true},
		{Addr: 0x1005, Len: 7, Op: "LEA", Text: "LEAQ main.f(SB), AX"},
		{Addr: 0x100c, Len: 5, Op: "JMP", Text: "JMP main.f+17(SB)"},
		{Addr: 0x1011, Len: 5, Op: "JMP", Text: "JMP main.f+3(SB)"}, // mid-instruction
		{Addr: 0x1016, Len: 5, Op: "JMP", Text: "JMP main.f+99999999999999999999(SB)"},
		{Addr: 0x101b, Len: 5, Op: "JMP", Text: "JMP main.f(SB)"},
	}
	want := []string{
		"CALL main.f(SB)",
		"LEAQ main.f(SB), AX",
		"JMP L2",
		"JMP main.f+3(SB)",
		"JMP main.f+99999999999999999999(SB)",
		"JMP L1",
	}
	got := norm.Normalize("main.f", insts, norm.Options{})
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Normalize mismatch (-want +got):\n%s", diff)
	}
}

// TestNormalize_IPRelativeDataSym covers an IP-relative displacement
// resolved through DataSym; the target is relative to the next
// instruction.
func TestNormalize_IPRelativeDataSym(t *testing.T) {
	insts := []norm.Inst{
		{Addr: 0x1000, Len: 7, Op: "MOV", Text: "MOVQ 0x10(IP), AX"},
	}
	dataSym := func(addr uint64) (string, uint64, uint64) {
		if addr >= 0x1010 && addr < 0x1020 {
			return "main.x", 0x1010, 16
		}
		return "", 0, 0
	}
	got := norm.Normalize("main.f", insts, norm.Options{DataSym: dataSym})
	if want := "MOVQ main.x+7(IP), AX"; got[0] != want {
		t.Errorf("got %q, want %q", got[0], want)
	}
}

// TestNormalize_UnparsablePairs checks that pair starts and follow-ups
// the parser cannot read are left alone instead of being resolved
// against a made-up base or offset.
func TestNormalize_UnparsablePairs(t *testing.T) {
	tests := []struct {
		name string
		in   []norm.Inst
		want []string
	}{
		{"addis register form",
			[]norm.Inst{
				{Op: "ADDIS", Text: "ADDIS $0,R4,R5"},
				{Op: "MOVD", Text: "MOVD 8(R5),R6"},
			},
			[]string{"ADDIS $0, R4, R5", "MOVD 8(R5), R6"}},
		{"addis nonzero base",
			[]norm.Inst{
				{Op: "ADDIS", Text: "ADDIS R3,$1,R5"},
				{Op: "MOVD", Text: "MOVD 8(R5),R6"},
			},
			[]string{"ADDIS R3, $1, R5", "MOVD 8(R5), R6"}},
		{"auipc negative immediate",
			[]norm.Inst{
				{Op: "AUIPC", Text: "AUIPC $-1, X5"},
				{Op: "MOV", Text: "MOV 16(X5), X10"},
			},
			[]string{"AUIPC $<page>, X5", "MOV 16(X5), X10"}},
		{"adrp register operand",
			[]norm.Inst{
				{Op: "ADRP", Text: "ADRP R2, R1"},
				{Op: "LDR", Text: "MOVD 8(R1), R4"},
			},
			[]string{"ADRP R2, R1", "MOVD 8(R1), R4"}},
		{"overflowing displacement",
			[]norm.Inst{
				{Op: "ADRP", Text: "ADRP 4096(PC), R1"},
				{Op: "LDR", Text: "MOVD 99999999999999999999(R1), R4"},
			},
			[]string{"ADRP <page>(PC), R1", "MOVD 99999999999999999999(R1), R4"}},
		{"overflowing add",
			[]norm.Inst{
				{Op: "ADRP", Text: "ADRP 4096(PC), R1"},
				{Op: "ADD", Text: "ADD $99999999999999999999, R1, R2"},
			},
			[]string{"ADRP <page>(PC), R1", "ADD $99999999999999999999, R1, R2"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for i := range tt.in {
				tt.in[i].Addr, tt.in[i].Len = 0x2000+uint64(4*i), 4
			}
			got := norm.Normalize("main.f", tt.in, norm.Options{})
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("Normalize mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestTargets(t *testing.T) {
	lines := []norm.Line{{Target: 3}, {Target: -1}, {Target: 1}, {Target: 3}}
	if diff := cmp.Diff([]int{1, 3}, norm.Targets(lines)); diff != "" {
		t.Errorf("Targets mismatch (-want +got):\n%s", diff)
	}
	label := norm.TargetOrderLabels(lines)
	if got := label(1) + " " + label(3); got != "L1 L2" {
		t.Errorf("labels = %q, want L1 L2", got)
	}
}
