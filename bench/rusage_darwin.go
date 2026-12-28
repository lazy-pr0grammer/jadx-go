//go:build darwin

package bench

import (
	"os"
	"syscall"
)

func childMaxRSSMiB(ps *os.ProcessState) (float64, bool) {
	if ps == nil {
		return 0, false
	}
	rusage, ok := ps.SysUsage().(*syscall.Rusage)
	if !ok {
		return 0, false
	}
	// On macOS/Darwin, rusage.Maxrss is reported in bytes.
	return float64(rusage.Maxrss) / (1024.0 * 1024.0), true
}
