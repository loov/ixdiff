package main

import (
	"encoding/json"
	"io"

	"github.com/loov/ixdiff/ixdiff"
)

// jsonSummary is the machine-readable form of the summary report.
// Every key is always present. Functions holds at most Top entries
// ranked by Sort, so a list of length Top may be truncated.
type jsonSummary struct {
	Old        string                `json:"old"`
	New        string                `json:"new"`
	Arch       string                `json:"arch"`
	Counts     jsonCounts            `json:"counts"`
	SizeDelta  int64                 `json:"size_delta"`
	SpillDelta int                   `json:"spill_delta"`
	SlotDelta  int                   `json:"slot_delta"`
	OpDelta    ixdiff.OpCount        `json:"op_delta"`
	Packages   []ixdiff.PackageDelta `json:"packages"`
	Top        int                   `json:"top"`
	Sort       string                `json:"sort"`
	Functions  []jsonFuncReport      `json:"functions"`
}

// jsonCounts is the pair classification breakdown. Relocations counts
// functions whose bytes differ only by relocation; they are not
// included in Changed.
type jsonCounts struct {
	Identical   int `json:"identical"`
	Changed     int `json:"changed"`
	Relocations int `json:"relocations"`
	Added       int `json:"added"`
	Removed     int `json:"removed"`
}

// jsonFuncReport describes one function in either the ranked summary
// list or a --fn report. Diff is present for a uniquely matched --fn
// and for every ranked function with --all: the edit script of a
// changed function, or the full listing of an added or removed one.
// Relocation-only functions never carry one.
type jsonFuncReport struct {
	Name           string         `json:"name"`
	RenamedFrom    string         `json:"renamed_from,omitempty"`
	State          string         `json:"state"`
	SizeDelta      int64          `json:"size_delta"`
	InstDelta      *int           `json:"inst_delta,omitempty"`
	SpillDelta     *int           `json:"spill_delta,omitempty"`
	SlotDelta      *int           `json:"slot_delta,omitempty"`
	RelocationOnly bool           `json:"relocation_only,omitempty"`
	OpDelta        ixdiff.OpCount `json:"op_delta,omitempty"`
	Diff           []jsonDiffLine `json:"diff,omitempty"`
}

// jsonDiffLine is one line of a function diff. OldAddr is present for
// equal and delete lines and NewAddr for equal and insert lines; zero
// is a real address (wasm function index, archive offset).
type jsonDiffLine struct {
	Op      string  `json:"op"` // "equal", "delete", or "insert"
	OldAddr *uint64 `json:"old_addr,omitempty"`
	NewAddr *uint64 `json:"new_addr,omitempty"`
	Text    string  `json:"text"`
}

// writeJSONSummary emits the summary report as one JSON object. With
// --all every ranked function carries its diff (changed) or full
// listing (added, removed).
func (c *cmdDiff) writeJSONSummary(w io.Writer, arch string, d *ixdiff.Diff, pairs []ixdiff.Pair) error {
	sum := ixdiff.Summarize(pairs)
	ranked := rankPairs(pairs, c.top, c.sortBy, c.stateSet)
	funcs := make([]jsonFuncReport, 0, len(ranked))
	for _, p := range ranked {
		var lines []ixdiff.Line
		if c.all && p.State != ixdiff.RelocationOnly {
			var err error
			if lines, err = d.Lines(p); err != nil {
				return err
			}
		}
		funcs = append(funcs, funcReport(p, lines, true, c.all))
	}

	packages := cappedPackages(pairs)
	if packages == nil {
		packages = []ixdiff.PackageDelta{}
	}
	return encodeJSON(w, jsonSummary{
		Old:  c.oldPath,
		New:  c.newPath,
		Arch: arch,
		Counts: jsonCounts{
			Identical:   sum.Counts[ixdiff.Identical],
			Changed:     sum.Counts[ixdiff.Changed],
			Relocations: sum.Counts[ixdiff.RelocationOnly],
			Added:       sum.Counts[ixdiff.Added],
			Removed:     sum.Counts[ixdiff.Removed],
		},
		SizeDelta:  sum.SizeDelta,
		SpillDelta: sum.SpillDelta,
		SlotDelta:  sum.SlotDelta,
		OpDelta:    sum.Ops,
		Packages:   packages,
		Top:        c.top,
		Sort:       c.sortBy,
		Functions:  funcs,
	})
}

// writeJSONFuncs emits the --fn reports as one JSON array. A uniquely
// matched changed function includes its full diff; ambiguous matches
// are listed without one, mirroring the text output. A function
// matched by several --fn values is reported once, at its first match.
func (c *cmdDiff) writeJSONFuncs(w io.Writer, d *ixdiff.Diff, pairs []ixdiff.Pair) error {
	reports := []jsonFuncReport{}
	seen := map[string]bool{}
	for _, name := range c.fns {
		matches, err := matchFuncs(pairs, name)
		if err != nil {
			return err
		}
		withDiff := len(matches) == 1
		for _, p := range matches {
			if seen[p.Name] {
				continue
			}
			seen[p.Name] = true
			var lines []ixdiff.Line
			if withDiff && p.State != ixdiff.Identical && p.State != ixdiff.RelocationOnly {
				if lines, err = d.Lines(p); err != nil {
					return err
				}
			}
			// Changed functions always report their stats; added and
			// removed ones only when uniquely matched, matching the
			// text output that lists ambiguous matches without detail.
			withStats := withDiff || p.State == ixdiff.Changed
			reports = append(reports, funcReport(p, lines, withStats, withDiff))
		}
	}
	return encodeJSON(w, reports)
}

// funcReport converts one pair; withStats includes the instruction
// deltas and withDiff the edit script.
func funcReport(p ixdiff.Pair, lines []ixdiff.Line, withStats, withDiff bool) jsonFuncReport {
	r := jsonFuncReport{
		Name:        p.Name,
		RenamedFrom: p.RenamedFrom,
		State:       displayState(p.State),
		SizeDelta:   p.SizeDelta,
	}
	switch p.State {
	case ixdiff.Identical:
		return r
	case ixdiff.RelocationOnly:
		r.RelocationOnly = true
		return r
	}
	if withStats {
		r.InstDelta = &p.InstDelta
		r.SpillDelta = &p.SpillDelta
		r.SlotDelta = &p.SlotDelta
		r.OpDelta = p.OpDelta
	}
	if withDiff {
		for _, l := range lines {
			dl := jsonDiffLine{Op: l.Op.String(), Text: l.Text}
			if l.Op != ixdiff.Insert {
				dl.OldAddr = &l.OldAddr
			}
			if l.Op != ixdiff.Delete {
				dl.NewAddr = &l.NewAddr
			}
			r.Diff = append(r.Diff, dl)
		}
	}
	return r
}

// encodeJSON writes v indented, with a trailing newline.
func encodeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	// Symbol names such as std::vector<int> stay greppable.
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}
