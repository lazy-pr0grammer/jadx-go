//go:build darwin

package main

import (
	"os"
	"syscall"
)

func maxRSSMiB(ps *os.ProcessState) (float64, bool) {
	if ps == nil {
		return 0, false
	}
	rusage, ok := ps.SysUsage().(*syscall.Rusage)
	if !ok || rusage.Maxrss <= 0 {
		return 0, false
	}
	// macOS reports Maxrss in bytes.
	return float64(rusage.Maxrss) / (1024.0 * 1024.0), true
}
