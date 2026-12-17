// Package testbin compiles the fixture program in testdata/src into
// binaries for tests.
//
// Binaries are cached under os.UserCacheDir()/ixdiff-testbin, keyed by
// the build configuration, the fixture sources and the Go version, so
// they are reused across test runs and shared between concurrent test
// processes. Entries for old sources or toolchains are never removed;
// delete the directory to reclaim the space.
package testbin

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
)

// sources holds the fixture program. It is embedded rather than read
// from disk so that builds work under -trimpath and from any working
// directory. testdata/src has no go.mod because embed refuses files of
// a nested module; build writes one.
//
//go:embed testdata/src/*.go testdata/src/*.s
var sources embed.FS

// goMod is the go.mod written next to the fixture sources.
const goMod = "module fixture\n\ngo 1.26\n"

// Config selects how the fixture binary is compiled.
// The zero value builds for the host platform with default flags.
type Config struct {
	GOOS    string // target OS; host OS when empty
	GOARCH  string // target architecture; host architecture when empty
	GCFlags string // passed as -gcflags
	// Tags is passed as -tags. "pad" adds a layout-shifting function,
	// "mulx" an amd64 MULXQ and requires GOARCH amd64.
	Tags string
}

// Build compiles the fixture program with cfg and returns the path to
// the resulting binary. It skips the test when the go tool is not
// available and fails it when compilation fails.
func Build(tb testing.TB, cfg Config) string {
	tb.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		tb.Skipf("go tool not available: %v", err)
	}
	path, err := cached(cfg)()
	if err != nil {
		tb.Fatalf("building fixture %+v: %v", cfg, err)
	}
	return path
}

var (
	// mu guards builds.
	mu     sync.Mutex
	builds = map[Config]func() (string, error){}
)

// cached returns the memoized build function for cfg.
func cached(cfg Config) func() (string, error) {
	mu.Lock()
	defer mu.Unlock()
	once, ok := builds[cfg]
	if !ok {
		once = sync.OnceValues(func() (string, error) {
			root, err := cacheRoot()
			if err != nil {
				return "", err
			}
			return build(cfg, root)
		})
		builds[cfg] = once
	}
	return once
}

// cacheRoot returns the directory that holds cached sources and
// binaries. Without a per-user cache directory it falls back to a
// private temporary directory for this process: a fixed name in the
// shared temp directory could be planted by another user.
func cacheRoot() (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return os.MkdirTemp("", "ixdiff-testbin-*")
	}
	dir = filepath.Join(dir, "ixdiff-testbin")
	return dir, os.MkdirAll(dir, 0o700)
}

// buildEnv pins every environment variable that changes what go build
// produces, so the user's settings cannot leak into fixtures.
func buildEnv(goos, goarch string) []string {
	return append(os.Environ(),
		"GOOS="+goos,
		"GOARCH="+goarch,
		"CGO_ENABLED=0",
		"GOENV=off", // ignore flags set with go env -w
		"GOFLAGS=",
		"GOWORK=off",
		"GOEXPERIMENT=",
		"GOFIPS140=",
		"GO386=",
		"GOAMD64=",
		"GOARM=",
		"GOARM64=",
		"GOMIPS=",
		"GOMIPS64=",
		"GOPPC64=",
		"GORISCV64=",
		"GOWASM=",
	)
}

// goVersion reports the version of the go tool on PATH.
var goVersion = sync.OnceValues(func() (string, error) {
	cmd := exec.Command("go", "env", "GOVERSION")
	cmd.Env = buildEnv(runtime.GOOS, runtime.GOARCH)
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("go env GOVERSION: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
})

// build compiles the fixture program with cfg into root, reusing a
// binary already built there with the same sources and toolchain.
func build(cfg Config, root string) (string, error) {
	goos, goarch := cfg.GOOS, cfg.GOARCH
	if goos == "" {
		goos = runtime.GOOS
	}
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	if goarch != "amd64" && slices.Contains(strings.Split(cfg.Tags, ","), "mulx") {
		return "", fmt.Errorf("tag mulx requires GOARCH amd64, got %s", goarch)
	}

	version, err := goVersion()
	if err != nil {
		return "", err
	}
	srcHash, err := hashSources()
	if err != nil {
		return "", err
	}
	src, err := writeSources(root, srcHash)
	if err != nil {
		return "", err
	}

	h := sha256.New()
	fmt.Fprintf(h, "%s\n%s\n%s/%s\n%q\n%q\n", version, srcHash, goos, goarch, cfg.GCFlags, cfg.Tags)
	out := filepath.Join(root, "fixture-"+hex.EncodeToString(h.Sum(nil))[:32])
	if goos == "windows" {
		out += ".exe"
	}
	if _, err := os.Stat(out); err == nil {
		return out, nil
	}

	// Build to a unique name and rename, so concurrent test processes
	// never see a partially written binary.
	tmp, err := os.CreateTemp(root, "tmp-*")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	_ = tmp.Close()
	defer func() { _ = os.Remove(tmpName) }()

	args := []string{"build", "-buildvcs=false", "-o", tmpName}
	if cfg.GCFlags != "" {
		args = append(args, "-gcflags", cfg.GCFlags)
	}
	if cfg.Tags != "" {
		args = append(args, "-tags", cfg.Tags)
	}
	args = append(args, ".")

	cmd := exec.Command("go", args...)
	cmd.Dir = src
	cmd.Env = buildEnv(goos, goarch)
	if output, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("go build: %w\n%s", err, output)
	}
	if err := os.Rename(tmpName, out); err != nil {
		// Another process may have won the race; its binary is equivalent.
		if _, statErr := os.Stat(out); statErr != nil {
			return "", err
		}
	}
	return out, nil
}

// hashSources returns a hash of the embedded fixture sources.
func hashSources() (string, error) {
	h := sha256.New()
	h.Write([]byte(goMod))
	err := fs.WalkDir(sources, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := sources.ReadFile(path)
		if err != nil {
			return err
		}
		fmt.Fprintf(h, "%s %d\n", path, len(data))
		h.Write(data)
		return nil
	})
	return hex.EncodeToString(h.Sum(nil))[:32], err
}

// writeSources materializes the fixture module under root and returns
// its directory. The directory is stable for a given srcHash so that
// the go build cache can reuse compiled packages.
func writeSources(root, srcHash string) (string, error) {
	dir := filepath.Join(root, "src-"+srcHash)
	if _, err := os.Stat(dir); err == nil {
		return dir, nil
	}

	tmp, err := os.MkdirTemp(root, "tmp-src-*")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(tmp) }()

	files, err := fs.Sub(sources, "testdata/src")
	if err != nil {
		return "", err
	}
	if err := os.CopyFS(tmp, files); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(tmp, "go.mod"), []byte(goMod), 0o644); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, dir); err != nil {
		// Another process may have written the same sources first.
		if _, statErr := os.Stat(dir); statErr != nil {
			return "", errors.Join(err, statErr)
		}
	}
	return dir, nil
}
