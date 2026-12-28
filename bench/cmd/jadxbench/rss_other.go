//go:build !linux && !darwin

package main

import "os"

// maxRSSMiB is unavailable on this platform; the benchmark still reports
// wall-clock time and output verification.
func maxRSSMiB(_ *os.ProcessState) (float64, bool) {
	return 0, false
}
