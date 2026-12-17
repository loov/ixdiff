package main

import (
	"io"
	"os"
	"strings"
	"testing"
)

func TestPaletteFor_AutoFollowsWriterAndEnvironment(t *testing.T) {
	// /dev/null is a character device, so it stands in for a terminal.
	tty, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tty.Close() })

	tests := []struct {
		name          string
		noColor, term string
		w             io.Writer
		want          palette
	}{
		{name: "terminal", term: "xterm", w: tty, want: ansi},
		{name: "non-file writer", term: "xterm", w: new(strings.Builder), want: palette{}},
		{name: "NO_COLOR set", noColor: "1", term: "xterm", w: tty, want: palette{}},
		{name: "NO_COLOR empty", noColor: "", term: "xterm", w: tty, want: ansi},
		{name: "dumb terminal", term: "dumb", w: tty, want: palette{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("NO_COLOR", tt.noColor)
			t.Setenv("TERM", tt.term)
			got, err := paletteFor("auto", tt.w)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("paletteFor(auto) = %q, want %q", got, tt.want)
			}
		})
	}
}
