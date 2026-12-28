//go:build !linux && !darwin

package bench

import "os"

func childMaxRSSMiB(_ *os.ProcessState) (float64, bool) {
	return 0, false
}
