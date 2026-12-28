package ir

import (
	"fmt"
	"strings"

	"github.com/skylot/jadx/jadx-go/pkg/clsp"
	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

// OpKind is the high-level decompiler IR operation kind.
type OpKind uint8

const (
	OpNop OpKind = iota
	OpMove
	OpConstInt
	OpConstFloat
	OpConstDouble
	OpConstStr
	OpConstClass
	OpConstNull
	OpUnary
	OpBinary
	OpCast
	OpCmp
	OpArrayLen
	OpNewInstance
	OpNewArray
	OpFilledNewArray
	OpFillArrayData
	OpArrayGet
	OpArrayPut
	OpInstanceGet
	OpInstancePut
	OpStaticGet
	OpStaticPut
	OpInvoke
	OpConstructor
	OpCheckCast
	OpInstanceOf
	OpIf
	OpGoto
	OpSwitch
	OpReturn
	OpThrow
	OpMonitorEnter
	OpMonitorExit
	OpPhi
	OpMoveException
	OpTernary
)

// InvokeKind distinguishes Dalvik invoke variants.
type InvokeKind uint8

const (
	InvokeVirtual InvokeKind = iota
	InvokeSuper
	InvokeDirect
	InvokeStatic
	InvokeInterface
	InvokePolymorphic
	InvokeCustom
)

// CondOp represents a comparison operator for OpIf.
type CondOp uint8

const (
	CondEQ CondOp = iota
	CondNE
	CondLT
	CondGE
	CondGT
	CondLE
)

// Negate returns the logical inverse of c.
func (c CondOp) Negate() CondOp {
	switch c {
	case CondEQ:
		return CondNE
	case CondNE:
		return CondEQ
	case CondLT:
		return CondGE
	case CondGE:
		return CondLT
	case CondGT:
		return CondLE
	case CondLE:
		return CondGT
	default:
		return CondNE
	}
}

func (c CondOp) String() string {
	switch c {
	case CondEQ:
		return "=="
	case CondNE:
		return "!="
	case CondLT:
		return "<"
	case CondGE:
		return ">="
	case CondGT:
		return ">"
	case CondLE:
		return "<="
	default:
		return "=="
	}
}

// TypeKind categorizes inferred Java/Dalvik types.
type TypeKind uint8

const (
	TypeUnknown TypeKind = iota
	TypeVoid
	TypeBoolean
	TypeByte
	TypeChar
	TypeShort
	TypeInt
	TypeLong
	TypeFloat
	TypeDouble
	TypeObject
	TypeArray
	TypeNull
)

// Type represents a Java/DEX type with optional generic descriptor.
type Type struct {
	Kind TypeKind
	Desc string // DEX descriptor, e.g. "Ljava/lang/String;", "[I", "I"
}

var (
	TUnknown = Type{Kind: TypeUnknown}
	TVoid    = Type{Kind: TypeVoid, Desc: "V"}
	TBoolean = Type{Kind: TypeBoolean, Desc: "Z"}
	TByte    = Type{Kind: TypeByte, Desc: "B"}
	TChar    = Type{Kind: TypeChar, Desc: "C"}
	TShort   = Type{Kind: TypeShort, Desc: "S"}
	TInt     = Type{Kind: TypeInt, Desc: "I"}
	TLong    = Type{Kind: TypeLong, Desc: "J"}
	TFloat   = Type{Kind: TypeFloat, Desc: "F"}
	TDouble  = Type{Kind: TypeDouble, Desc: "D"}
	TNull    = Type{Kind: TypeNull, Desc: "Ljava/lang/Object;"}
	TObject  = Type{Kind: TypeObject, Desc: "Ljava/lang/Object;"}
	TString  = Type{Kind: TypeObject, Desc: "Ljava/lang/String;"}
)

// TypeFromDesc converts a DEX type descriptor into an IR Type.
func TypeFromDesc(desc string) Type {
	if desc == "" {
		return TUnknown
	}
	switch desc {
	case "V":
		return TVoid
	case "Z":
		return TBoolean
	case "B":
		return TByte
	case "C":
		return TChar
	case "S":
		return TShort
	case "I":
		return TInt
	case "J":
		return TLong
	case "F":
		return TFloat
	case "D":
		return TDouble
	}
	if desc[0] == '[' {
		return Type{Kind: TypeArray, Desc: desc}
	}
	return Type{Kind: TypeObject, Desc: desc}
}

// ElemType returns the element Type of an array Type.
func (t Type) ElemType() Type {
	if t.Kind == TypeArray && len(t.Desc) > 1 {
		return TypeFromDesc(t.Desc[1:])
	}
	return TObject
}

// IsNumeric returns true for byte, char, short, int, long, float, double.
func (t Type) IsNumeric() bool {
	return t.Kind >= TypeByte && t.Kind <= TypeDouble
}

// IsIntLike returns true for boolean, byte, char, short, int.
func (t Type) IsIntLike() bool {
	return t.Kind >= TypeBoolean && t.Kind <= TypeInt
}

// IsRef returns true for object, array, or null.
func (t Type) IsRef() bool {
	return t.Kind == TypeObject || t.Kind == TypeArray || t.Kind == TypeNull
}

// IsWide returns true for long or double.
func (t Type) IsWide() bool {
	return t.Kind == TypeLong || t.Kind == TypeDouble
}

// VarRef identifies a Dalvik register + SSA version.
type VarRef struct {
	Reg  int32 // original Dalvik register number (-1 if literal/none)
	SSA  int32 // SSA variable ID (0 = unassigned, >= 1 = unique SSA var)
	Type Type
}

// Key returns a compact uint64 key for maps if needed.
func (v VarRef) Valid() bool {
	return v.Reg >= 0
}

// Insn is a single IR instruction inside a BasicBlock.
type Insn struct {
	PC   uint32
	Op   OpKind
	Dead bool // marked dead by DCE or folded into another insn

	HasDst bool
	Dst    VarRef

	Args       []VarRef
	inlineArgs [3]VarRef // inline backing storage for <=3 args (avoids separate slice alloc)

	// Extra payloads depending on Op:
	SubOp      string           // unary/binary op string ("+", "-", "~", etc.)
	Cond       CondOp           // for OpIf
	HasLit     bool             // for binary lit ops or if-*z (comparing against 0/null)
	IntLit     int64            // literal integer / wide bits
	FloatLit   float64          // float / double literal
	StrLit     string           // string literal or type descriptor
	TypeRef    Type             // target type (cast, new-instance, new-array, check-cast, instance-of)
	FieldRef   dex.FieldID      // for iget/iput/sget/sput
	MethodRef  dex.MethodID     // for invoke / constructor
	CallSite   dex.CallSite     // for invoke-custom (LambdaMetafactory / StringConcatFactory)
	InvokeKind InvokeKind       // for OpInvoke
	Switch     []dex.SwitchCase // for OpSwitch
	ArrayData  dex.ArrayPayload // for OpFillArrayData
	PhiPreds   []int            // predecessor block IDs matching Args for OpPhi

	// Inline expression support (used during codegen)
	Inlined bool
	Diamond bool // emit diamond `new ArrayList<>()` for generic constructors
}

// BasicBlock is a CFG node containing straight-line IR instructions.
type BasicBlock struct {
	ID      int
	StartPC uint32
	EndPC   uint32
	Insns   []*Insn

	Succs []int // successor block IDs; for OpIf: [0]=trueTarget, [1]=falseFallthrough
	Preds []int

	// Dominator tree
	IDom        int
	DomChildren []int
	DomFrontier []int

	// Exception handling metadata
	IsCatch   bool
	CatchType string // empty for catch-all (Throwable)
	TryStart  int    // index of TryGroup if inside try, -1 otherwise
	TryIDs    []int  // all active TryGroup indices covering this block

	// Loop metadata
	IsLoopHeader bool
	LoopBackPred []int // predecessors that form a back-edge to this header
}

// TryGroup groups contiguous try blocks sharing the same handler table.
type TryGroup struct {
	ID         int
	StartPC    uint32
	EndPC      uint32
	Handlers   []CatchLink
	CatchAllBB int // -1 if none
}

// CatchLink links an exception type descriptor to a catch BasicBlock ID.
type CatchLink struct {
	TypeDesc string
	BlockID  int
}

// SSAVarInfo tracks definition, uses, inferred type, and name of one SSA variable.
type SSAVarInfo struct {
	ID       int32
	Reg      int32
	Type     Type
	GenType  string // optional formatted Java generic type (e.g. "List<String>")
	DefBlock int    // -1 for method parameters / this
	DefInsn  *Insn // nil for parameters / this / catch param
	UseCount int
	IsParam  bool
	IsThis   bool
	IsCatch  bool
	Name     string // debug info name if available
	ConstSet bool   // true if known constant
	ConstOp  OpKind
	ConstInt int64
	ConstStr string
}

// MethodIR holds the full IR for a single method during decompilation.
type MethodIR struct {
	Dex         *dex.File
	ClassDesc   string
	Method      dex.MethodID
	AccessFlags uint32
	Code        dex.CodeItem
	Debug       dex.DebugInfo
	Signature   string
	Throws      []string

	Blocks     []*BasicBlock
	pcToBlkArr []int32        // fast O(1) PC -> block ID+1 (0 = none) for maxPC <= 4096
	pcToBlkMap map[uint32]int // fallback for huge methods
	TryGroups  []TryGroup

	// Contiguous backing slabs to eliminate per-Insn and per-SSAVar heap allocations
	insnSlab []Insn
	blkSlab  []BasicBlock

	// SSA table indexed by SSAVar ID (1-based; index 0 is unused sentinel)
	SSAVars []SSAVarInfo
	Params  []int32 // SSA IDs of method parameters (excluding this)
	ThisVar int32   // SSA ID of 'this' (0 if static)

	// Resource resolver (optional: maps 0x7f...... -> "R.type.name")
	ResLookup func(uint32) (string, bool)
	// Classpath hierarchy graph (optional: core.jcst + app classes for supertype unification)
	Clsp *clsp.Graph
}

func (m *MethodIR) BlockAtPC(pc uint32) (int, bool) {
	if m.pcToBlkArr != nil {
		if int(pc) < len(m.pcToBlkArr) && m.pcToBlkArr[pc] > 0 {
			return int(m.pcToBlkArr[pc] - 1), true
		}
		return 0, false
	}
	id, ok := m.pcToBlkMap[pc]
	return id, ok
}

func (m *MethodIR) SetBlockAtPC(pc uint32, id int) {
	if m.pcToBlkArr != nil {
		if int(pc) < len(m.pcToBlkArr) {
			m.pcToBlkArr[pc] = int32(id + 1)
		}
		return
	}
	if m.pcToBlkMap == nil {
		m.pcToBlkMap = make(map[uint32]int, 8)
	}
	m.pcToBlkMap[pc] = id
}

func (m *MethodIR) allocInsn(pc uint32) *Insn {
	m.insnSlab = append(m.insnSlab, Insn{PC: pc})
	return &m.insnSlab[len(m.insnSlab)-1]
}

func (m *MethodIR) NewSSAVar(reg int32, typ Type, defBlock int, defInsn *Insn) int32 {
	if len(m.SSAVars) == 0 {
		m.SSAVars = append(m.SSAVars, SSAVarInfo{}) // sentinel index 0
	}
	id := int32(len(m.SSAVars))
	m.SSAVars = append(m.SSAVars, SSAVarInfo{
		ID:       id,
		Reg:      reg,
		Type:     typ,
		DefBlock: defBlock,
		DefInsn:  defInsn,
	})
	return id
}

func (m *MethodIR) Var(id int32) *SSAVarInfo {
	if id <= 0 || int(id) >= len(m.SSAVars) {
		return nil
	}
	return &m.SSAVars[id]
}

// IsStatic returns true if this method has ACC_STATIC.
func (m *MethodIR) IsStatic() bool {
	return m.AccessFlags&dex.AccStatic != 0
}

// IsConstructor returns true if this method is <init>.
func (m *MethodIR) IsConstructor() bool {
	return m.Method.Name == "<init>"
}

// IsStaticInit returns true if this method is <clinit>.
func (m *MethodIR) IsStaticInit() bool {
	return m.Method.Name == "<clinit>"
}

// FormatVarName returns a fallback human-readable variable name for debugging.
func FormatVarName(id int32) string {
	return fmt.Sprintf("v%d", id)
}

// ShortClassName extracts simple class name from a DEX descriptor or dotted name.
func ShortClassName(desc string) string {
	name := dex.DescriptorToJava(desc)
	if idx := strings.LastIndexByte(name, '.'); idx >= 0 {
		return name[idx+1:]
	}
	return name
}
