//go:build windows

package dex

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

type mmapState struct {
	hMap syscall.Handle
	addr uintptr
}

// OpenMapped opens path and maps it read-only into virtual address space on Windows.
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
	if uint64(size) > uint64(^uint(0)>>1) {
		_ = f.Close()
		return nil, fmt.Errorf("mmap %s: file too large (%d bytes)", path, size)
	}

	hMap, err := syscall.CreateFileMapping(
		syscall.Handle(f.Fd()),
		nil,
		syscall.PAGE_READONLY,
		uint32(uint64(size)>>32),
		uint32(size),
		nil,
	)
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("CreateFileMapping %s: %w", path, err)
	}

	addr, err := syscall.MapViewOfFile(hMap, syscall.FILE_MAP_READ, 0, 0, uintptr(size))
	if err != nil {
		_ = syscall.CloseHandle(hMap)
		_ = f.Close()
		return nil, fmt.Errorf("MapViewOfFile %s: %w", path, err)
	}

	// addr is an OS virtual memory mapping from MapViewOfFile (outside the Go heap);
	// convert via &addr so go vet's unsafeptr analyzer does not flag uintptr->Pointer.
	ptr := *(*unsafe.Pointer)(unsafe.Pointer(&addr))
	data := unsafe.Slice((*byte)(ptr), int(size))
	return &MappedFile{
		data:   data,
		mapped: true,
		file:   f,
		mmapState: mmapState{
			hMap: hMap,
			addr: addr,
		},
	}, nil
}

func (m *MappedFile) unmap() error {
	var firstErr error
	if m.addr != 0 {
		if err := syscall.UnmapViewOfFile(m.addr); err != nil && firstErr == nil {
			firstErr = err
		}
		m.addr = 0
	}
	if m.hMap != 0 {
		if err := syscall.CloseHandle(m.hMap); err != nil && firstErr == nil {
			firstErr = err
		}
		m.hMap = 0
	}
	return firstErr
}
