// Command ixdiff compares the assembly of two binaries.
//
// It is intended for understanding how compiler or build-flag changes
// affect the generated code: which functions changed, by how much, and
// what the instruction-level differences are.
//
// Usage:
//
//	ixdiff <old> <new>                     summary and top-N tables
//	ixdiff <binary>                        stats of a single binary
//	ixdiff --fn main.main <binary>         disassembly of one function
//	ixdiff --fn runtime.mapaccess1 a b     assembly diff of one function
//	ixdiff --top 100 --sort insts a b      rank by instruction-count delta
package main

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime"
	"runtime/debug"
	"runtime/pprof"
	"slices"
	"strconv"
	"strings"

	"github.com/zeebo/clingy"

	"github.com/loov/disasm/objfile"
	"github.com/loov/ixdiff/ixdiff"
)

func main() {
	// SIGINT keeps its default handling: the comparison does not
	// observe a context, so trapping the signal would only make Ctrl-C
	// ignored until the run finishes.
	os.Exit(runCLI(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

// runCLI runs the command and returns the exit code. clingy prints
// usage and argument errors to its stdout, so output written before
// the command executes is held back and sent to stderr when parsing
// failed; a redirected report then never receives usage text.
func runCLI(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var usage bytes.Buffer
	out := &switchWriter{w: &usage}
	ok, err := clingy.Environment{
		Name:   "ixdiff",
		Root:   new(cmdDiff),
		Args:   args,
		Stdout: out,
		Stderr: stderr,
		Wrap: func(ctx context.Context, cmd clingy.Command) error {
			out.w = stdout
			return cmd.Execute(ctx)
		},
	}.Run(ctx, nil)
	if ok {
		fmt.Fprint(stdout, usage.String())
	} else {
		fmt.Fprint(stderr, usage.String())
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
	}
	if !ok || err != nil {
		return 1
	}
	return 0
}

// switchWriter forwards writes to w, which can be replaced between
// writes.
type switchWriter struct{ w io.Writer }

func (s *switchWriter) Write(p []byte) (int, error) { return s.w.Write(p) }

// version reports the module version and VCS revision recorded in the
// build info.
func version() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	v := info.Main.Version
	for _, s := range info.Settings {
		if s.Key == "vcs.revision" && len(s.Value) >= 12 {
			v += " (" + s.Value[:12] + ")"
		}
	}
	return v
}

// defaultTop is the default --top.
const defaultTop = 100

// cmdDiff compares two binaries and reports their assembly differences.
type cmdDiff struct {
	fns     []string
	filters []string
	top     int
	sortBy  string
	states  []string
	// stateSet is states parsed for rankPairs; nil keeps every state.
	stateSet map[ixdiff.State]bool
	maskSP   bool
	json     bool
	sideBy   bool
	blocks   bool
	all      bool
	version  bool
	color    string
	cpuProf  string
	memProf  string
	pal      palette

	// oldArg and newArg are the positional arguments, nil when
	// omitted; Execute copies them to oldPath and newPath.
	oldArg, newArg   *string
	oldPath, newPath string

	// objOld and objNew are the raw object files, opened by Execute
	// only for the --blocks renderer, which decodes functions itself.
	objOld, objNew *objfile.Binary
}

// setState marks the states kept by a --state value, initializing the
// set on first use.
func (c *cmdDiff) setState(states ...ixdiff.State) {
	if c.stateSet == nil {
		c.stateSet = map[ixdiff.State]bool{}
	}
	for _, s := range states {
		c.stateSet[s] = true
	}
}

// Setup declares the flags and arguments for the diff command.
func (c *cmdDiff) Setup(params clingy.Parameters) {
	c.fns = params.Flag("fn", "diff the function with this name or substring", []string(nil),
		clingy.Repeated).([]string)
	c.filters = params.Flag("filter", "limit the summary to functions containing this substring, ~regexp", []string(nil),
		clingy.Repeated).([]string)
	c.top = params.Flag("top", "number of functions to list in ranking tables", defaultTop,
		clingy.Transform(strconv.Atoi)).(int)
	c.sortBy = params.Flag("sort", "ranking order for tables: size, insts, spills, slots, or name", "size").(string)
	c.states = params.Flag("state", "limit tables to functions in this state: changed, added, or removed", []string(nil),
		clingy.Repeated).([]string)
	c.maskSP = params.Flag("mask-sp", "ignore stack-offset shifts caused by frame size changes", false,
		clingy.Transform(strconv.ParseBool), clingy.Boolean).(bool)
	c.json = params.Flag("json", "emit machine-readable JSON instead of text", false,
		clingy.Transform(strconv.ParseBool), clingy.Boolean).(bool)
	c.sideBy = params.Flag("side-by-side", "show function diffs as two columns", false,
		clingy.Transform(strconv.ParseBool), clingy.Boolean).(bool)
	c.blocks = params.Flag("blocks", "match basic blocks before diffing, tolerating block reordering", false,
		clingy.Transform(strconv.ParseBool), clingy.Boolean).(bool)
	c.all = params.Flag("all", "follow the summary with a diff of every function in the ranking table", false,
		clingy.Transform(strconv.ParseBool), clingy.Boolean).(bool)
	c.color = params.Flag("color", "colorize diffs: auto, always, or never", "auto").(string)
	c.version = params.Flag("version", "print the module version and VCS revision", false,
		clingy.Transform(strconv.ParseBool), clingy.Boolean).(bool)
	c.cpuProf = params.Flag("cpuprofile", "write a CPU profile to this file", "", clingy.Advanced).(string)
	c.memProf = params.Flag("memprofile", "write an allocation profile to this file at exit", "", clingy.Advanced).(string)

	// old is optional only so that a bare --version parses; Execute
	// requires it otherwise.
	c.oldArg = params.Arg("old", "path to the baseline binary; required unless --version", clingy.Optional).(*string)
	c.newArg = params.Arg("new", "path to the changed binary; omitted: report on old alone", clingy.Optional).(*string)
}

// Execute runs the comparison and writes the report to stdout.
func (c *cmdDiff) Execute(ctx context.Context) (err error) {
	if c.version {
		fmt.Fprintln(clingy.Stdout(ctx), version())
		return nil
	}
	if c.oldArg == nil {
		return errors.New("missing <old> argument, see ixdiff --help")
	}
	c.oldPath = *c.oldArg
	if c.newArg != nil {
		c.newPath = *c.newArg
	}
	if c.top < 0 {
		return fmt.Errorf("--top must not be negative, got %d", c.top)
	}
	switch c.sortBy {
	case "size", "insts", "spills", "slots", "name":
	default:
		return fmt.Errorf("unknown sort order %q, expected size, insts, spills, slots, or name", c.sortBy)
	}
	for _, s := range c.states {
		switch s {
		case "changed":
			// Relocation-only pairs display as changed in the tables.
			c.setState(ixdiff.Changed, ixdiff.RelocationOnly)
		case "added":
			c.setState(ixdiff.Added)
		case "removed":
			c.setState(ixdiff.Removed)
		default:
			return fmt.Errorf("unknown --state %q, expected changed, added, or removed", s)
		}
	}
	if err := c.checkFlags(); err != nil {
		return err
	}
	if c.pal, err = paletteFor(c.color, clingy.Stdout(ctx)); err != nil {
		return err
	}
	// Profile errors join the returned error, so a truncated profile
	// fails the run.
	if c.cpuProf != "" {
		stop, err := startCPUProfile(c.cpuProf)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, stop()) }()
	}
	if c.memProf != "" {
		defer func() { err = errors.Join(err, writeAllocProfile(c.memProf)) }()
	}

	old, err := ixdiff.Open(c.oldPath)
	if err != nil {
		return fmt.Errorf("opening old binary: %w", err)
	}
	defer old.Close()
	stdout := clingy.Stdout(ctx)
	if c.newArg == nil {
		if len(c.fns) > 0 {
			return writeFuncListings(stdout, old, c.fns)
		}
		return writeStats(stdout, old, c.top)
	}
	new, err := ixdiff.Open(c.newPath)
	if err != nil {
		return fmt.Errorf("opening new binary: %w", err)
	}
	defer new.Close()

	d, err := ixdiff.Compare(old, new, &ixdiff.Options{MaskSP: c.maskSP})
	if err != nil {
		return err
	}

	// The blocks renderer decodes and normalizes functions itself,
	// which needs the raw object files.
	c.objOld, c.objNew = old.Object(), new.Object()

	pairs := d.Pairs()

	if len(c.fns) > 0 {
		return c.executeFuncs(stdout, d, pairs)
	}

	pairs, err = filterPairs(pairs, c.filters)
	if err != nil {
		return err
	}

	if c.json {
		return c.writeJSONSummary(stdout, old.Arch(), d, pairs)
	}
	writeSummary(stdout, pairs, c.top, c.sortBy, c.stateSet)
	if c.all {
		return c.writeAll(stdout, d, pairs)
	}
	return nil
}

// checkFlags rejects set flags that the selected mode would silently
// ignore: comparison flags with a single binary, table flags with
// --fn, and text rendering flags with --json. A flag set to its
// default, such as --sort size, is indistinguishable from an unset one
// and passes.
func (c *cmdDiff) checkFlags() error {
	if c.newArg == nil {
		if flags := c.setFlags("--filter", "--sort", "--state", "--mask-sp", "--json",
			"--side-by-side", "--blocks", "--all", "--color"); len(flags) > 0 {
			return fmt.Errorf("%s need two binaries, got only %q", strings.Join(flags, ", "), *c.oldArg)
		}
	}
	if len(c.fns) > 0 {
		if flags := c.setFlags("--filter", "--top", "--sort", "--state", "--all"); len(flags) > 0 {
			return fmt.Errorf("%s do not apply to --fn", strings.Join(flags, ", "))
		}
	}
	if c.json {
		if flags := c.setFlags("--side-by-side", "--blocks", "--color"); len(flags) > 0 {
			return fmt.Errorf("%s do not apply to --json", strings.Join(flags, ", "))
		}
	}
	return nil
}

// setFlags returns the names that were set to a non-default value.
func (c *cmdDiff) setFlags(names ...string) []string {
	var set []string
	for _, name := range names {
		var ok bool
		switch name {
		case "--filter":
			ok = len(c.filters) > 0
		case "--top":
			ok = c.top != defaultTop
		case "--sort":
			ok = c.sortBy != "size"
		case "--state":
			ok = len(c.states) > 0
		case "--mask-sp":
			ok = c.maskSP
		case "--json":
			ok = c.json
		case "--side-by-side":
			ok = c.sideBy
		case "--blocks":
			ok = c.blocks
		case "--all":
			ok = c.all
		case "--color":
			ok = c.color != "auto"
		default:
			panic("setFlags: unknown flag " + name)
		}
		if ok {
			set = append(set, name)
		}
	}
	return set
}

// startCPUProfile starts CPU profiling into path; stop ends it and
// closes the file.
func startCPUProfile(path string) (stop func() error, err error) {
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	if err := pprof.StartCPUProfile(f); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return func() error {
		pprof.StopCPUProfile()
		return f.Close()
	}, nil
}

// writeAllocProfile writes the allocation profile to path. It runs
// after the binaries are closed, so its in-use figures are close to
// zero; the allocation totals cover the whole run.
func writeAllocProfile(path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	runtime.GC()
	return errors.Join(pprof.Lookup("allocs").WriteTo(f, 0), f.Close())
}

// writeAll appends a diff section for every function in the ranking
// table, in table order, so one invocation yields a complete report.
func (c *cmdDiff) writeAll(w io.Writer, d *ixdiff.Diff, pairs []ixdiff.Pair) error {
	for _, p := range rankPairs(pairs, c.top, c.sortBy, c.stateSet) {
		fmt.Fprintln(w)
		if err := c.writeFunc(w, d, p); err != nil {
			return err
		}
	}
	return nil
}

// executeFuncs reports the assembly diff of every function named by a
// --fn flag, in the order given, separated by blank lines.
func (c *cmdDiff) executeFuncs(w io.Writer, d *ixdiff.Diff, pairs []ixdiff.Pair) error {
	if c.json {
		return c.writeJSONFuncs(w, d, pairs)
	}
	// Resolve every name first so a typo fails before any output.
	resolved := make([][]ixdiff.Pair, len(c.fns))
	for i, name := range c.fns {
		var err error
		if resolved[i], err = matchFuncs(pairs, name); err != nil {
			return err
		}
	}
	// A function named by several --fn values is shown once, at its
	// first unique match, as in the JSON output.
	seen := map[string]bool{}
	for i, name := range c.fns {
		matches := resolved[i]
		if len(matches) == 1 && seen[matches[0].Name] {
			continue
		}
		if i > 0 {
			fmt.Fprintln(w)
		}
		if len(matches) > 1 {
			fmt.Fprintf(w, "%q matches %d functions:\n", name, len(matches))
			for _, p := range matches {
				fmt.Fprintf(w, "  %-9s %+7d bytes  %s\n", displayState(p.State), p.SizeDelta, p.Name)
			}
			continue
		}
		seen[matches[0].Name] = true
		if err := c.writeFunc(w, d, matches[0]); err != nil {
			return err
		}
	}
	return nil
}

// filterPairs keeps pairs whose name matches any filter: a substring,
// or a regular expression when prefixed with ~. Without filters all
// pairs are kept.
func filterPairs(pairs []ixdiff.Pair, filters []string) ([]ixdiff.Pair, error) {
	if len(filters) == 0 {
		return pairs, nil
	}
	matchers := make([]func(string) bool, 0, len(filters))
	for _, f := range filters {
		if pattern, ok := strings.CutPrefix(f, "~"); ok {
			re, err := regexp.Compile(pattern)
			if err != nil {
				return nil, fmt.Errorf("invalid --filter %q: %w", f, err)
			}
			matchers = append(matchers, re.MatchString)
		} else {
			matchers = append(matchers, func(name string) bool {
				return strings.Contains(name, f)
			})
		}
	}
	var kept []ixdiff.Pair
	for _, p := range pairs {
		for _, match := range matchers {
			if match(p.Name) {
				kept = append(kept, p)
				break
			}
		}
	}
	return kept, nil
}

// matchFuncs resolves a --fn value against the pairs' names and, for
// renamed functions, their old names.
func matchFuncs(pairs []ixdiff.Pair, query string) ([]ixdiff.Pair, error) {
	return matchNames(pairs, query, func(p ixdiff.Pair) []string {
		if p.RenamedFrom != "" {
			return []string{p.Name, p.RenamedFrom}
		}
		return []string{p.Name}
	})
}

// matchNames resolves a --fn value: an item with an exact name wins,
// otherwise every item with a name containing query is returned. With
// no match at all the error suggests the closest known names.
func matchNames[T any](items []T, query string, names func(T) []string) ([]T, error) {
	var matches []T
	var all []string
	for _, item := range items {
		ns := names(item)
		if slices.Contains(ns, query) {
			return []T{item}, nil
		}
		if slices.ContainsFunc(ns, func(n string) bool { return strings.Contains(n, query) }) {
			matches = append(matches, item)
		}
		all = append(all, ns...)
	}
	if len(matches) == 0 {
		if near := closestNames(all, query, 3); len(near) > 0 {
			return nil, fmt.Errorf("function %q not found, did you mean: %s", query, strings.Join(near, ", "))
		}
		return nil, fmt.Errorf("function %q not found", query)
	}
	return matches, nil
}

// closestNames returns up to n of names nearest to name by Levenshtein
// distance, ignoring names that differ in more than half their length.
func closestNames(names []string, name string, n int) []string {
	type scored struct {
		name string
		dist int
	}
	var candidates []scored
	for _, c := range names {
		if d := levenshtein(name, c); d <= max(len(name), len(c))/2 {
			candidates = append(candidates, scored{c, d})
		}
	}
	slices.SortFunc(candidates, func(a, b scored) int {
		return cmp.Or(cmp.Compare(a.dist, b.dist), cmp.Compare(a.name, b.name))
	})
	nearest := make([]string, 0, n)
	for _, c := range candidates[:min(n, len(candidates))] {
		nearest = append(nearest, c.name)
	}
	return nearest
}

// levenshtein returns the edit distance between a and b using a
// two-row dynamic program.
func levenshtein(a, b string) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}

// writeFunc reports one function pair: a note for identical,
// relocation-only, added, and removed functions, a full assembly diff
// for changed ones.
func (c *cmdDiff) writeFunc(w io.Writer, d *ixdiff.Diff, p ixdiff.Pair) error {
	switch p.State {
	case ixdiff.Identical:
		fmt.Fprintf(w, "%s is byte-identical in both binaries\n", p.Name)
		return nil
	case ixdiff.RelocationOnly:
		// The relocation note needs no lines and reads the same in
		// every layout, so neither --blocks nor --side-by-side apply.
		writeFuncDiff(w, p, nil, c.pal)
		return nil
	case ixdiff.Added, ixdiff.Removed:
		fmt.Fprintf(w, "%s is %v (%+d bytes)\n", p.Name, p.State, p.SizeDelta)
	default:
		if c.blocks {
			return c.writeFuncBlocks(w, p)
		}
	}
	lines, err := d.Lines(p)
	if err != nil {
		return err
	}
	if c.sideBy {
		writeFuncDiffSide(w, p, lines, c.pal)
	} else {
		writeFuncDiff(w, p, lines, c.pal)
	}
	return nil
}
