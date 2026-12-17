//go:build rename

package main

import (
	"fmt"
	"os"
)

// aaaRenamed has the body of aaaPad under another name, so comparing
// a "pad" build with a "rename" build exercises rename detection.
func aaaRenamed() {
	for i := 0; i < 100; i++ {
		fmt.Println("padding", i, i*i, i*i*i)
	}
}

func init() {
	if os.Getenv("IXDIFF_PAD") == "run" {
		aaaRenamed()
	}
}
