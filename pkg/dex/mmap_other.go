//go:build !unix && !windows

package dex

import "os"

type mmapState struct{}

// OpenMapped reads path into memory on platforms without OS mmap support.
func OpenMapped(path string) (*MappedFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return &MappedFile{data: data, mapped: false}, nil
}

func (m *MappedFile) unmap() error {
	return nil
}
