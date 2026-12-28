//go:build linux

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
	// Linux reports Maxrss in KiB.
	return float64(rusage.Maxrss) / 1024.0, true
}
