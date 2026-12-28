package clsp

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"io"
	"os"
)

const (
	jcstMagic   = "jadx-cst"
	jcstVersion = 6
)

// TypeEnum ordinals matching jadx.core.clsp.ClsSet.TypeEnum
const (
	typeWildcard       byte = 0
	typeGeneric        byte = 1
	typeGenericTypeVar byte = 2
	typeOuterGeneric   byte = 3
	typeObject         byte = 4
	typeArray          byte = 5
	typePrimitive      byte = 6
)

// LoadFile loads a JADX .jcst classpath set (e.g. core.jcst) into a compact Graph.
func LoadFile(path string) (*Graph, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Load(f)
}

// Load parses a JADX .jcst binary stream using compact integer-indexed arrays
// and a hashed override set so the entire Android SDK fits in ~2-3 MiB of RAM.
func Load(r io.Reader) (*Graph, error) {
	br := bufio.NewReaderSize(r, 32*1024)

	var hdr [8]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, fmt.Errorf("read jcst header: %w", err)
	}
	if string(hdr[:]) != jcstMagic {
		return nil, fmt.Errorf("invalid jcst magic %q", string(hdr[:]))
	}
	ver, err := br.ReadByte()
	if err != nil {
		return nil, err
	}
	if ver != jcstVersion {
		return nil, fmt.Errorf("unsupported jcst version %d (expected %d)", ver, jcstVersion)
	}

	var apiLevel, fullApiLevel, clsCount int32
	if err := binary.Read(br, binary.BigEndian, &apiLevel); err != nil {
		return nil, err
	}
	if err := binary.Read(br, binary.BigEndian, &fullApiLevel); err != nil {
		return nil, err
	}
	if err := binary.Read(br, binary.BigEndian, &clsCount); err != nil {
		return nil, err
	}
	if clsCount < 0 || clsCount > 500000 {
		return nil, fmt.Errorf("invalid jcst class count: %d", clsCount)
	}

	g := NewGraph(int(clsCount))
	g.APILevel = int(apiLevel)
	g.FullAPILevel = int(fullApiLevel)

	// Pass 1: class headers (id = 0..clsCount-1)
	var accFlags int32
	var strBuf [256]byte
	for i := int32(0); i < clsCount; i++ {
		if err := binary.Read(br, binary.BigEndian, &accFlags); err != nil {
			return nil, err
		}
		if _, err := br.ReadByte(); err != nil { // ClspClassSource
			return nil, err
		}
		name, err := readU8String(br, strBuf[:])
		if err != nil {
			return nil, err
		}
		g.addInternal(name)
	}

	g.sdkClassCount = clsCount
	objectID := g.nameToID["java.lang.Object"]

	// Pass 2: parents, type parameters, methods
	for i := int32(0); i < clsCount; i++ {
		parents, err := readParents(br, objectID, strBuf[:])
		if err != nil {
			return nil, fmt.Errorf("jcst class %d parents: %w", i, err)
		}
		g.parents[i] = parents

		// Skip class type parameters
		if err := skipArgTypesList(br, strBuf[:]); err != nil {
			return nil, fmt.Errorf("jcst class %d typeParams: %w", i, err)
		}

		// Methods: store compact (clsID, methodHash(name, paramCount)) for O(1) @Override checks
		var mCount int16
		if err := binary.Read(br, binary.BigEndian, &mCount); err != nil {
			return nil, fmt.Errorf("jcst class %d mCount: %w", i, err)
		}
		for m := int16(0); m < mCount; m++ {
			mName, err := readU8String(br, strBuf[:])
			if err != nil {
				return nil, err
			}
			argCount, err := readArgTypesListCount(br, strBuf[:])
			if err != nil {
				return nil, err
			}
			if err := skipArgType(br, strBuf[:]); err != nil { // retType
				return nil, err
			}
			if err := skipArgTypesList(br, strBuf[:]); err != nil { // genericArgTypes
				return nil, err
			}
			if err := skipArgType(br, strBuf[:]); err != nil { // genericRetType
				return nil, err
			}
			if err := skipArgTypesList(br, strBuf[:]); err != nil { // typeParameters
				return nil, err
			}
			var mFlags int32
			if err := binary.Read(br, binary.BigEndian, &mFlags); err != nil {
				return nil, err
			}
			if err := skipArgTypesList(br, strBuf[:]); err != nil { // throws
				return nil, err
			}
			// Ignore constructors, static, private, and final methods for @Override eligibility
			if mName != "<init>" && mName != "<clinit>" && (mFlags&0x001a) == 0 {
				g.addMethodKey(i, mName, argCount)
			}
		}
	}

	return g, nil
}

func readU8String(br *bufio.Reader, buf []byte) (string, error) {
	n, err := br.ReadByte()
	if err != nil {
		return "", err
	}
	if n == 0 {
		return "", nil
	}
	if _, err := io.ReadFull(br, buf[:n]); err != nil {
		return "", err
	}
	return string(buf[:n]), nil
}

func readParents(br *bufio.Reader, objectID int32, strBuf []byte) ([]int32, error) {
	b, err := br.ReadByte()
	if err != nil {
		return nil, err
	}
	cnt := int8(b)
	switch {
	case cnt == -1 || cnt == 0:
		return nil, nil
	case cnt == -2:
		if objectID >= 0 {
			return []int32{objectID}, nil
		}
		return nil, nil
	default:
		out := make([]int32, 0, cnt)
		for i := int8(0); i < cnt; i++ {
			id, err := readArgTypeClsID(br, strBuf)
			if err != nil {
				return nil, err
			}
			if id >= 0 {
				out = append(out, id)
			}
		}
		return out, nil
	}
}

func readArgTypesListCount(br *bufio.Reader, strBuf []byte) (int, error) {
	cnt, err := br.ReadByte()
	if err != nil {
		return 0, err
	}
	for i := byte(0); i < cnt; i++ {
		if err := skipArgType(br, strBuf); err != nil {
			return 0, err
		}
	}
	return int(cnt), nil
}

func skipArgTypesList(br *bufio.Reader, strBuf []byte) error {
	_, err := readArgTypesListCount(br, strBuf)
	return err
}

func skipArgType(br *bufio.Reader, strBuf []byte) error {
	_, err := readArgTypeClsID(br, strBuf)
	return err
}

// readArgTypeClsID skips one ArgType in .jcst and returns its class ID if OBJECT/GENERIC (else -1).
func readArgTypeClsID(br *bufio.Reader, strBuf []byte) (int32, error) {
	b, err := br.ReadByte()
	if err != nil {
		return -1, err
	}
	if int8(b) == -1 {
		return -1, nil
	}
	switch b {
	case typeWildcard:
		bound, err := br.ReadByte()
		if err != nil {
			return -1, err
		}
		if bound != 0 { // WildcardBound.UNBOUND == 0
			if _, err := readArgTypeClsID(br, strBuf); err != nil {
				return -1, err
			}
		}
		return -1, nil
	case typeOuterGeneric:
		if _, err := readArgTypeClsID(br, strBuf); err != nil {
			return -1, err
		}
		return readArgTypeClsID(br, strBuf)
	case typeGeneric:
		var id int32
		if err := binary.Read(br, binary.BigEndian, &id); err != nil {
			return -1, err
		}
		if err := skipArgTypesList(br, strBuf); err != nil {
			return -1, err
		}
		return id, nil
	case typeGenericTypeVar:
		if _, err := readU8String(br, strBuf); err != nil {
			return -1, err
		}
		if err := skipArgTypesList(br, strBuf); err != nil {
			return -1, err
		}
		return -1, nil
	case typeObject:
		var id int32
		if err := binary.Read(br, binary.BigEndian, &id); err != nil {
			return -1, err
		}
		return id, nil
	case typeArray:
		_, err := readArgTypeClsID(br, strBuf)
		return -1, err
	case typePrimitive:
		_, err := br.ReadByte()
		return -1, err
	default:
		return -1, fmt.Errorf("unknown jcst ArgType ordinal: %d", b)
	}
}

func hashMethodSig(clsID int32, name string, paramCount int) uint64 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(name))
	var pc [2]byte
	pc[0] = byte(paramCount)
	pc[1] = byte(paramCount >> 8)
	_, _ = h.Write(pc[:])
	return (uint64(uint32(clsID)) << 32) | uint64(h.Sum32())
}
