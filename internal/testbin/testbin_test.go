package testbin

import (
	"debug/elf"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

func TestBuild_CompilesAndCaches(t *testing.T) {
	path := Build(t, Config{})
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat built binary: %v", err)
	}
	if info.Size() == 0 {
		t.Error("built binary is empty")
	}
	if again := Build(t, Config{}); again != path {
		t.Errorf("same config rebuilt at different path: %q vs %q", again, path)
	}
	if other := Build(t, Config{GCFlags: "-l"}); other == path {
		t.Errorf("different config reused path %q", path)
	}
}

// buildFresh builds cfg into an empty cache so the go tool actually runs.
func buildFresh(t *testing.T, cfg Config) string {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skipf("go tool not available: %v", err)
	}
	path, err := build(cfg, t.TempDir())
	if err != nil {
		t.Fatalf("building fixture %+v: %v", cfg, err)
	}
	return path
}

func TestBuild_ReusesCacheAcrossProcesses(t *testing.T) {
	root := t.TempDir()
	first, err := build(Config{}, root)
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(first)
	if err != nil {
		t.Fatal(err)
	}
	second, err := build(Config{}, root)
	if err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(second)
	if err != nil {
		t.Fatal(err)
	}
	if first != second || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		t.Errorf("second build did not reuse %q", first)
	}
	leftovers, _ := filepath.Glob(filepath.Join(root, "tmp-*"))
	if len(leftovers) > 0 {
		t.Errorf("temporary files left behind: %q", leftovers)
	}
}

func TestBuild_IgnoresUserGoEnvironment(t *testing.T) {
	work := filepath.Join(t.TempDir(), "go.work")
	if err := os.WriteFile(work, []byte("go 1.26\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOWORK", work)
	t.Setenv("GOFLAGS", "-race")
	t.Setenv("GOAMD64", "bogus")
	t.Setenv("GOEXPERIMENT", "bogus")
	buildFresh(t, Config{GOOS: "linux", GOARCH: "amd64"})
}

func TestBuild_CrossArchWithTags(t *testing.T) {
	path := buildFresh(t, Config{GOOS: "linux", GOARCH: "riscv64", Tags: "pad"})
	f, err := elf.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if f.Machine != elf.EM_RISCV {
		t.Errorf("machine = %v, want %v", f.Machine, elf.EM_RISCV)
	}
	syms, err := f.Symbols()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(syms, func(s elf.Symbol) bool { return s.Name == "main.aaaPad" }) {
		t.Error("pad tag did not reach the build: main.aaaPad missing")
	}
}

func TestBuild_RejectsMulxOffAMD64(t *testing.T) {
	if _, err := build(Config{GOOS: "linux", GOARCH: "arm64", Tags: "pad,mulx"}, t.TempDir()); err == nil {
		t.Error("mulx on arm64 built without error")
	}
}
