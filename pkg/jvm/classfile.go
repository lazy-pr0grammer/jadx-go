package jvm

import (
	"encoding/binary"
	"fmt"
	"math"
)

const classMagic uint32 = 0xCAFEBABE

// Constant pool tags (JVMS §4.4)
const (
	cpUtf8               byte = 1
	cpInteger            byte = 3
	cpFloat              byte = 4
	cpLong               byte = 5
	cpDouble             byte = 6
	cpClass              byte = 7
	cpString             byte = 8
	cpFieldref           byte = 9
	cpMethodref          byte = 10
	cpInterfaceMethodref byte = 11
	cpNameAndType        byte = 12
	cpMethodHandle       byte = 15
	cpMethodType         byte = 16
	cpDynamic            byte = 17
	cpInvokeDynamic      byte = 18
	cpModule             byte = 19
	cpPackage            byte = 20
)

type cpEntry struct {
	tag  byte
	str  string
	i64  int64
	f64  float64
	u16a uint16
	u16b uint16
	kind byte // MethodHandle reference_kind
}

type ExceptionEntry struct {
	StartPC   uint16
	EndPC     uint16
	HandlerPC uint16
	CatchType string // empty for catch-all
}

type LocalVarEntry struct {
	StartPC uint16
	Length  uint16
	Name    string
	Desc    string
	Index   uint16
}

type CodeAttr struct {
	MaxStack   uint16
	MaxLocals  uint16
	Code       []byte
	Exceptions []ExceptionEntry
	Locals     []LocalVarEntry
}

type FieldInfo struct {
	AccessFlags uint16
	Name        string
	Desc        string
	Signature   string
	ConstIdx    uint16
}

type MethodInfo struct {
	AccessFlags uint16
	Name        string
	Desc        string
	Signature   string
	Throws      []string
	Code        *CodeAttr
}

type BootstrapMethod struct {
	HandleIdx uint16
	Args      []uint16
}

type ClassFile struct {
	MajorVersion uint16
	AccessFlags  uint16
	ThisClass    string // internal name e.g. "com/example/Foo"
	SuperClass   string
	Interfaces   []string
	Signature    string
	CP           []cpEntry
	Fields       []FieldInfo
	Methods      []MethodInfo
	Bootstraps   []BootstrapMethod
}

type reader struct {
	b   []byte
	pos int
}

func (r *reader) u1() (byte, error) {
	if r.pos+1 > len(r.b) {
		return 0, fmt.Errorf("unexpected EOF at %d", r.pos)
	}
	v := r.b[r.pos]
	r.pos++
	return v, nil
}

func (r *reader) u2() (uint16, error) {
	if r.pos+2 > len(r.b) {
		return 0, fmt.Errorf("unexpected EOF at %d", r.pos)
	}
	v := binary.BigEndian.Uint16(r.b[r.pos : r.pos+2])
	r.pos += 2
	return v, nil
}

func (r *reader) u4() (uint32, error) {
	if r.pos+4 > len(r.b) {
		return 0, fmt.Errorf("unexpected EOF at %d", r.pos)
	}
	v := binary.BigEndian.Uint32(r.b[r.pos : r.pos+4])
	r.pos += 4
	return v, nil
}

func (r *reader) bytes(n int) ([]byte, error) {
	if n < 0 || r.pos+n > len(r.b) {
		return nil, fmt.Errorf("unexpected EOF reading %d bytes at %d", n, r.pos)
	}
	sl := r.b[r.pos : r.pos+n]
	r.pos += n
	return sl, nil
}

// ParseClassFile parses a JVM .class byte slice into a ClassFile.
func ParseClassFile(data []byte) (*ClassFile, error) {
	r := &reader{b: data}
	magic, err := r.u4()
	if err != nil {
		return nil, err
	}
	if magic != classMagic {
		return nil, fmt.Errorf("invalid JVM class magic: 0x%08x", magic)
	}
	if _, err := r.u2(); err != nil { // minor
		return nil, err
	}
	major, err := r.u2()
	if err != nil {
		return nil, err
	}

	cpCount, err := r.u2()
	if err != nil {
		return nil, err
	}
	cf := &ClassFile{
		MajorVersion: major,
		CP:           make([]cpEntry, cpCount),
	}

	for i := uint16(1); i < cpCount; i++ {
		tag, err := r.u1()
		if err != nil {
			return nil, err
		}
		e := cpEntry{tag: tag}
		switch tag {
		case cpUtf8:
			l, err := r.u2()
			if err != nil {
				return nil, err
			}
			bs, err := r.bytes(int(l))
			if err != nil {
				return nil, err
			}
			e.str = string(bs)
		case cpInteger:
			v, err := r.u4()
			if err != nil {
				return nil, err
			}
			e.i64 = int64(int32(v))
		case cpFloat:
			v, err := r.u4()
			if err != nil {
				return nil, err
			}
			e.f64 = float64(math.Float32frombits(v))
			e.i64 = int64(v)
		case cpLong:
			hi, err := r.u4()
			if err != nil {
				return nil, err
			}
			lo, err := r.u4()
			if err != nil {
				return nil, err
			}
			e.i64 = int64((uint64(hi) << 32) | uint64(lo))
			cf.CP[i] = e
			i++ // wide entry consumes 2 slots
			continue
		case cpDouble:
			hi, err := r.u4()
			if err != nil {
				return nil, err
			}
			lo, err := r.u4()
			if err != nil {
				return nil, err
			}
			bits := (uint64(hi) << 32) | uint64(lo)
			e.f64 = math.Float64frombits(bits)
			e.i64 = int64(bits)
			cf.CP[i] = e
			i++ // wide entry consumes 2 slots
			continue
		case cpClass, cpString, cpMethodType, cpModule, cpPackage:
			u, err := r.u2()
			if err != nil {
				return nil, err
			}
			e.u16a = u
		case cpFieldref, cpMethodref, cpInterfaceMethodref, cpNameAndType, cpDynamic, cpInvokeDynamic:
			a, err := r.u2()
			if err != nil {
				return nil, err
			}
			b, err := r.u2()
			if err != nil {
				return nil, err
			}
			e.u16a, e.u16b = a, b
		case cpMethodHandle:
			k, err := r.u1()
			if err != nil {
				return nil, err
			}
			idx, err := r.u2()
			if err != nil {
				return nil, err
			}
			e.kind, e.u16a = k, idx
		default:
			return nil, fmt.Errorf("unknown constant pool tag %d at %d", tag, i)
		}
		cf.CP[i] = e
	}

	cf.AccessFlags, err = r.u2()
	if err != nil {
		return nil, err
	}
	thisIdx, err := r.u2()
	if err != nil {
		return nil, err
	}
	superIdx, err := r.u2()
	if err != nil {
		return nil, err
	}
	cf.ThisClass = cf.className(thisIdx)
	if superIdx != 0 {
		cf.SuperClass = cf.className(superIdx)
	}

	ifcCount, err := r.u2()
	if err != nil {
		return nil, err
	}
	for i := uint16(0); i < ifcCount; i++ {
		idx, err := r.u2()
		if err != nil {
			return nil, err
		}
		cf.Interfaces = append(cf.Interfaces, cf.className(idx))
	}

	// Fields
	fCount, err := r.u2()
	if err != nil {
		return nil, err
	}
	cf.Fields = make([]FieldInfo, fCount)
	for i := uint16(0); i < fCount; i++ {
		af, err := r.u2()
		if err != nil {
			return nil, err
		}
		ni, err := r.u2()
		if err != nil {
			return nil, err
		}
		di, err := r.u2()
		if err != nil {
			return nil, err
		}
		fi := FieldInfo{AccessFlags: af, Name: cf.utf8(ni), Desc: cf.utf8(di)}
		ac, err := r.u2()
		if err != nil {
			return nil, err
		}
		for a := uint16(0); a < ac; a++ {
			aName, aData, err := cf.readAttr(r)
			if err != nil {
				return nil, err
			}
			switch aName {
			case "Signature":
				if len(aData) >= 2 {
					fi.Signature = cf.utf8(binary.BigEndian.Uint16(aData[0:2]))
				}
			case "ConstantValue":
				if len(aData) >= 2 {
					fi.ConstIdx = binary.BigEndian.Uint16(aData[0:2])
				}
			}
		}
		cf.Fields[i] = fi
	}

	// Methods
	mCount, err := r.u2()
	if err != nil {
		return nil, err
	}
	cf.Methods = make([]MethodInfo, mCount)
	for i := uint16(0); i < mCount; i++ {
		af, err := r.u2()
		if err != nil {
			return nil, err
		}
		ni, err := r.u2()
		if err != nil {
			return nil, err
		}
		di, err := r.u2()
		if err != nil {
			return nil, err
		}
		mi := MethodInfo{AccessFlags: af, Name: cf.utf8(ni), Desc: cf.utf8(di)}
		ac, err := r.u2()
		if err != nil {
			return nil, err
		}
		for a := uint16(0); a < ac; a++ {
			aName, aData, err := cf.readAttr(r)
			if err != nil {
				return nil, err
			}
			switch aName {
			case "Signature":
				if len(aData) >= 2 {
					mi.Signature = cf.utf8(binary.BigEndian.Uint16(aData[0:2]))
				}
			case "Exceptions":
				if len(aData) >= 2 {
					cnt := int(binary.BigEndian.Uint16(aData[0:2]))
					for k := 0; k < cnt && 2+k*2+2 <= len(aData); k++ {
						cIdx := binary.BigEndian.Uint16(aData[2+k*2 : 4+k*2])
						mi.Throws = append(mi.Throws, internalToDesc(cf.className(cIdx)))
					}
				}
			case "Code":
				if code, cerr := cf.parseCodeAttr(aData); cerr == nil {
					mi.Code = code
				}
			}
		}
		cf.Methods[i] = mi
	}

	// Class attributes
	ac, err := r.u2()
	if err != nil {
		return nil, err
	}
	for a := uint16(0); a < ac; a++ {
		aName, aData, err := cf.readAttr(r)
		if err != nil {
			return nil, err
		}
		switch aName {
		case "Signature":
			if len(aData) >= 2 {
				cf.Signature = cf.utf8(binary.BigEndian.Uint16(aData[0:2]))
			}
		case "BootstrapMethods":
			cf.parseBootstraps(aData)
		}
	}
	return cf, nil
}

func (cf *ClassFile) readAttr(r *reader) (string, []byte, error) {
	ni, err := r.u2()
	if err != nil {
		return "", nil, err
	}
	l, err := r.u4()
	if err != nil {
		return "", nil, err
	}
	d, err := r.bytes(int(l))
	if err != nil {
		return "", nil, err
	}
	return cf.utf8(ni), d, nil
}

func (cf *ClassFile) parseCodeAttr(data []byte) (*CodeAttr, error) {
	r := &reader{b: data}
	ms, err := r.u2()
	if err != nil {
		return nil, err
	}
	ml, err := r.u2()
	if err != nil {
		return nil, err
	}
	clen, err := r.u4()
	if err != nil {
		return nil, err
	}
	code, err := r.bytes(int(clen))
	if err != nil {
		return nil, err
	}
	exLen, err := r.u2()
	if err != nil {
		return nil, err
	}
	ca := &CodeAttr{MaxStack: ms, MaxLocals: ml, Code: code}
	for i := uint16(0); i < exLen; i++ {
		sp, _ := r.u2()
		ep, _ := r.u2()
		hp, _ := r.u2()
		ct, _ := r.u2()
		cName := ""
		if ct != 0 {
			cName = internalToDesc(cf.className(ct))
		}
		ca.Exceptions = append(ca.Exceptions, ExceptionEntry{StartPC: sp, EndPC: ep, HandlerPC: hp, CatchType: cName})
	}
	ac, err := r.u2()
	if err == nil {
		for i := uint16(0); i < ac; i++ {
			aName, aData, err := cf.readAttr(r)
			if err != nil {
				break
			}
			if aName == "LocalVariableTable" && len(aData) >= 2 {
				cnt := int(binary.BigEndian.Uint16(aData[0:2]))
				for k := 0; k < cnt && 2+k*10+10 <= len(aData); k++ {
					off := 2 + k*10
					ca.Locals = append(ca.Locals, LocalVarEntry{
						StartPC: binary.BigEndian.Uint16(aData[off : off+2]),
						Length:  binary.BigEndian.Uint16(aData[off+2 : off+4]),
						Name:    cf.utf8(binary.BigEndian.Uint16(aData[off+4 : off+6])),
						Desc:    cf.utf8(binary.BigEndian.Uint16(aData[off+6 : off+8])),
						Index:   binary.BigEndian.Uint16(aData[off+8 : off+10]),
					})
				}
			}
		}
	}
	return ca, nil
}

func (cf *ClassFile) parseBootstraps(data []byte) {
	r := &reader{b: data}
	cnt, err := r.u2()
	if err != nil {
		return
	}
	for i := uint16(0); i < cnt; i++ {
		hIdx, err := r.u2()
		if err != nil {
			return
		}
		argc, err := r.u2()
		if err != nil {
			return
		}
		bm := BootstrapMethod{HandleIdx: hIdx}
		for a := uint16(0); a < argc; a++ {
			arg, err := r.u2()
			if err != nil {
				return
			}
			bm.Args = append(bm.Args, arg)
		}
		cf.Bootstraps = append(cf.Bootstraps, bm)
	}
}

func (cf *ClassFile) utf8(idx uint16) string {
	if int(idx) < len(cf.CP) && cf.CP[idx].tag == cpUtf8 {
		return cf.CP[idx].str
	}
	return ""
}

func (cf *ClassFile) className(idx uint16) string {
	if int(idx) < len(cf.CP) && cf.CP[idx].tag == cpClass {
		return cf.utf8(cf.CP[idx].u16a)
	}
	return ""
}

func (cf *ClassFile) nameAndType(idx uint16) (string, string) {
	if int(idx) < len(cf.CP) && cf.CP[idx].tag == cpNameAndType {
		return cf.utf8(cf.CP[idx].u16a), cf.utf8(cf.CP[idx].u16b)
	}
	return "", ""
}

func internalToDesc(internal string) string {
	if internal == "" {
		return ""
	}
	if internal[0] == '[' || (internal[0] == 'L' && internal[len(internal)-1] == ';') {
		return internal
	}
	return "L" + internal + ";"
}
