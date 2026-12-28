package smali

import "github.com/skylot/jadx/jadx-go/pkg/dex"

// Class is the parsed representation of a single .smali file.
type Class struct {
	Descriptor  string
	SuperDesc   string
	Interfaces  []string
	SourceFile  string
	AccessFlags uint32
	Signature   string
	Fields      []Field
	Methods     []Method
}

// Field represents a `.field` directive in a .smali file.
type Field struct {
	Name        string
	TypeDesc    string
	AccessFlags uint32
	Signature   string
	InitExpr    string // formatted Java literal if `= ...` was present
}

// Method represents a `.method ... .end method` block.
type Method struct {
	Name        string
	ReturnDesc  string
	ParamDescs  []string
	ParamNames  map[int]string // p-register index -> debug parameter name
	AccessFlags uint32
	Signature   string
	Throws      []string

	HasRegisters bool
	Registers    int // from `.registers N`
	HasLocals    bool
	Locals       int // from `.locals N`

	Insns          []RawInsn
	Labels         map[string]int // label name -> instruction index
	Catches        []CatchSpec
	PackedSwitches map[string]PackedSwitch  // label -> payload
	SparseSwitches map[string][]SparseEntry // label -> payload
	ArrayPayloads  map[string]dex.ArrayPayload
	LocalHints     []LocalHint
}

// RawInsn is a single parsed Smali instruction line with its opcode and operand text.
type RawInsn struct {
	Index    int
	Opcode   string
	Operands string // raw operand string after opcode (comments stripped)
}

// CatchSpec describes a `.catch` or `.catchall` directive.
type CatchSpec struct {
	TypeDesc string // empty for .catchall
	StartLbl string
	EndLbl   string
	HandLbl  string
}

// PackedSwitch holds a `.packed-switch` payload.
type PackedSwitch struct {
	FirstKey int32
	Targets  []string
}

// SparseEntry maps one key to a target label in `.sparse-switch`.
type SparseEntry struct {
	Key    int32
	Target string
}

// LocalHint records a `.local vN, "name":Type` debug directive.
type LocalHint struct {
	RegToken string
	Name     string
	TypeDesc string
	StartIdx int
}

// InsCount returns the number of Dalvik input register slots (including `this` + wide pairs).
func (m *Method) InsCount() int {
	n := 0
	if m.AccessFlags&dex.AccStatic == 0 {
		n++ // p0 = this
	}
	for _, p := range m.ParamDescs {
		if dex.IsWideDescriptor(p) {
			n += 2
		} else {
			n++
		}
	}
	return n
}

// TotalRegisters computes total register count from `.registers` or `.locals`.
func (m *Method) TotalRegisters() int {
	ins := m.InsCount()
	if m.HasRegisters && m.Registers >= ins {
		return m.Registers
	}
	if m.HasLocals {
		return m.Locals + ins
	}
	return ins + 8
}
