package ixdiff

import (
	"cmp"
	"net/url"
	"slices"
	"strings"
)

// pkgOf extracts the package part of a Go symbol name: everything up
// to the first dot after the last slash, with generic type arguments
// stripped first. The linker escapes dots in the last path element
// ("gopkg.in/yaml%2ev3"); they are unescaped so the result is the
// import path. Runtime-generated symbols like type:.eq.x group under
// their prefix. Names without a dot, such as cgo and C functions, have
// no package: the result is empty.
func pkgOf(name string) string {
	if i := strings.IndexByte(name, '['); i >= 0 {
		name = name[:i]
	}
	start := strings.LastIndexByte(name, '/') + 1
	i := strings.IndexByte(name[start:], '.')
	if i < 0 {
		return ""
	}
	pkg := name[:start+i]
	if strings.Contains(pkg, "%") {
		if u, err := url.PathUnescape(pkg); err == nil {
			pkg = u
		}
	}
	return pkg
}

// PackageDelta aggregates the changes within one package. The JSON
// tags define the CLI's JSON output for the package rollup.
type PackageDelta struct {
	Name       string `json:"name"`
	SizeDelta  int64  `json:"size_delta"`
	InstDelta  int    `json:"inst_delta"`
	SpillDelta int    `json:"spill_delta"`
	SlotDelta  int    `json:"slot_delta"`
	Changed    int    `json:"changed"`
	Added      int    `json:"added"`
	Removed    int    `json:"removed"`
}

// PackageDeltas aggregates pairs by package, ordered by descending
// |size delta|, then name. Identical and relocation-only pairs are
// excluded: they carry no code change. Functions without a package
// (see [Func.Package]) share the row with the empty name.
func PackageDeltas(pairs []Pair) []PackageDelta {
	byPkg := map[string]*PackageDelta{}
	for _, p := range pairs {
		if p.State == Identical || p.State == RelocationOnly {
			continue
		}
		pkg := pkgOf(p.Name)
		d := byPkg[pkg]
		if d == nil {
			d = &PackageDelta{Name: pkg}
			byPkg[pkg] = d
		}
		d.SizeDelta += p.SizeDelta
		d.InstDelta += p.InstDelta
		d.SpillDelta += p.SpillDelta
		d.SlotDelta += p.SlotDelta
		switch p.State {
		case Changed:
			d.Changed++
		case Added:
			d.Added++
		case Removed:
			d.Removed++
		}
	}

	out := make([]PackageDelta, 0, len(byPkg))
	for _, d := range byPkg {
		out = append(out, *d)
	}
	slices.SortFunc(out, func(a, b PackageDelta) int {
		if c := cmp.Compare(abs64(b.SizeDelta), abs64(a.SizeDelta)); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})
	return out
}

func abs64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}
