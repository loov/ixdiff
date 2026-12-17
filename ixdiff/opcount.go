package ixdiff

// OpCount is an instruction-mnemonic histogram. Keys are mnemonics
// like "CALL", values are occurrence counts; in a delta the values are
// count changes and may be negative.
type OpCount map[string]int

// countOps builds a histogram of the mnemonics of ops.
func countOps(ops []string) OpCount {
	counts := make(OpCount, 64)
	for _, op := range ops {
		counts[op]++
	}
	return counts
}

// Delta returns to minus c per mnemonic, omitting zero entries.
func (c OpCount) Delta(to OpCount) OpCount {
	delta := OpCount{}
	for op, n := range to {
		if d := n - c[op]; d != 0 {
			delta[op] = d
		}
	}
	for op, n := range c {
		if _, ok := to[op]; !ok && n != 0 {
			delta[op] = -n
		}
	}
	return delta
}

// Add accumulates other into the receiver, which must be non-nil:
// start a sum from OpCount{}, not from a nil OpCount.
func (c OpCount) Add(other OpCount) {
	for op, n := range other {
		c[op] += n
	}
}

// Compact removes zero entries, which appear when accumulated deltas
// cancel out.
func (c OpCount) Compact() {
	for op, n := range c {
		if n == 0 {
			delete(c, op)
		}
	}
}

// Total returns the sum of all counts.
func (c OpCount) Total() int {
	total := 0
	for _, n := range c {
		total += n
	}
	return total
}
