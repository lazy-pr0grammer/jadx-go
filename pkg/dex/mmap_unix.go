//go:build unix

package dex

import (
	"fmt"
	"os"
	"syscall"
)

type mmapState struct{}

// OpenMapped opens path and maps it read-only into virtual address space.
func OpenMapped(path string) (*MappedFile, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	size := fi.Size()
	if size == 0 {
		_ = f.Close()
		return &MappedFile{data: nil}, nil
	}
	data, err := syscall.Mmap(int(f.Fd()), 0, int(size), syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("mmap %s: %w", path, err)
	}
	return &MappedFile{
		data:   data,
		mapped: true,
		file:   f,
	}, nil
}

func (m *MappedFile) unmap() error {
	if m.data == nil {
		return nil
	}
	return syscall.Munmap(m.data)
}
