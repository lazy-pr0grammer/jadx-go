package dex

import "os"

// MappedFile represents a read-only memory-mapped file (or fallback byte slice).
// Using mmap lets the OS page DEX data in and out cleanly without inflating Go heap RSS.
type MappedFile struct {
	data    []byte
	mapped  bool
	file    *os.File
	tmpPath string // if non-empty, deleted on Close
	mmapState
}

// WrapBytes wraps an existing in-memory byte slice as a MappedFile (no munmap on Close).
func WrapBytes(data []byte) *MappedFile {
	return &MappedFile{data: data, mapped: false}
}

// Data returns the backing read-only byte slice.
func (m *MappedFile) Data() []byte {
	return m.data
}

// Close releases the memory mapping, underlying file descriptor, and any temp file.
// Order is critical on Windows: unmap view & close mapping handle before closing file & removing temp path.
func (m *MappedFile) Close() error {
	if m == nil {
		return nil
	}
	var firstErr error
	if m.mapped {
		if err := m.unmap(); err != nil && firstErr == nil {
			firstErr = err
		}
		m.data = nil
		m.mapped = false
	}
	if m.file != nil {
		if err := m.file.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		m.file = nil
	}
	if m.tmpPath != "" {
		if err := os.Remove(m.tmpPath); err != nil && !os.IsNotExist(err) && firstErr == nil {
			firstErr = err
		}
		m.tmpPath = ""
	}
	return firstErr
}
