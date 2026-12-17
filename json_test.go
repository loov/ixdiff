package main

import (
	"strings"
	"testing"

	"github.com/loov/ixdiff/ixdiff"
)

func TestFuncReport_KeepsZeroAddressesPerSide(t *testing.T) {
	p := ixdiff.Pair{Name: "f", State: ixdiff.Changed}
	lines := []ixdiff.Line{
		{Op: ixdiff.Equal, OldAddr: 0, NewAddr: 0, Text: "a"},
		{Op: ixdiff.Delete, OldAddr: 0, Text: "b"},
		{Op: ixdiff.Insert, NewAddr: 0, Text: "c"},
	}
	var out strings.Builder
	if err := encodeJSON(&out, funcReport(p, lines, true, true).Diff); err != nil {
		t.Fatal(err)
	}
	want := `[
  {
    "op": "equal",
    "old_addr": 0,
    "new_addr": 0,
    "text": "a"
  },
  {
    "op": "delete",
    "old_addr": 0,
    "text": "b"
  },
  {
    "op": "insert",
    "new_addr": 0,
    "text": "c"
  }
]
`
	if out.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", out.String(), want)
	}
}

func TestEncodeJSON_KeepsAngleBrackets(t *testing.T) {
	var out strings.Builder
	if err := encodeJSON(&out, "std::vector<int>::push_back&"); err != nil {
		t.Fatal(err)
	}
	if got, want := out.String(), "\"std::vector<int>::push_back&\"\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
