package ir

import "github.com/skylot/jadx/jadx-go/pkg/dex"

func setArgs1(in *Insn, a VarRef) {
	in.inlineArgs[0] = a
	in.Args = in.inlineArgs[:1]
}

func setArgs2(in *Insn, a, b VarRef) {
	in.inlineArgs[0] = a
	in.inlineArgs[1] = b
	in.Args = in.inlineArgs[:2]
}

func setArgs3(in *Insn, a, b, c VarRef) {
	in.inlineArgs[0] = a
	in.inlineArgs[1] = b
	in.inlineArgs[2] = c
	in.Args = in.inlineArgs[:3]
}

func translateInsn(m *MethodIR, di dex.DecodedInsn, switches map[uint32][]dex.SwitchCase) *Insn {
	if di.Op == 0x00 { // nop
		return nil
	}
	f := m.Dex
	in := m.allocInsn(di.PC)

	reg := func(r int32) VarRef { return VarRef{Reg: r} }

	switch di.Op {
	// Moves
	case 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09:
		in.Op = OpMove
		in.HasDst = true
		in.Dst = reg(di.A)
		setArgs1(in, reg(di.B))
		return in

	case 0x0d: // move-exception
		in.Op = OpMoveException
		in.HasDst = true
		in.Dst = reg(di.A)
		return in

	// Returns
	case 0x0e: // return-void
		in.Op = OpReturn
		return in
	case 0x0f, 0x10, 0x11: // return, return-wide, return-object
		in.Op = OpReturn
		setArgs1(in, reg(di.A))
		return in

	// Constants
	case 0x12, 0x13, 0x14, 0x15: // const/4, const/16, const, const/high16
		in.Op = OpConstInt
		in.HasDst = true
		in.Dst = reg(di.A)
		in.IntLit = int64(di.B)
		return in
	case 0x16, 0x17, 0x18, 0x19: // const-wide*
		in.Op = OpConstInt
		in.HasDst = true
		in.Dst = VarRef{Reg: di.A, Type: TLong}
		in.IntLit = di.WideLit
		return in
	case 0x1a, 0x1b: // const-string*
		in.Op = OpConstStr
		in.HasDst = true
		in.Dst = VarRef{Reg: di.A, Type: TString}
		in.StrLit = f.String(uint32(di.B))
		return in
	case 0x1c: // const-class
		in.Op = OpConstClass
		in.HasDst = true
		in.Dst = VarRef{Reg: di.A, Type: TypeFromDesc("Ljava/lang/Class;")}
		in.TypeRef = TypeFromDesc(f.TypeDescriptor(uint32(di.B)))
		return in

	// Monitors
	case 0x1d:
		in.Op = OpMonitorEnter
		setArgs1(in, reg(di.A))
		return in
	case 0x1e:
		in.Op = OpMonitorExit
		setArgs1(in, reg(di.A))
		return in

	// Type checks & allocations
	case 0x1f: // check-cast
		in.Op = OpCheckCast
		t := TypeFromDesc(f.TypeDescriptor(uint32(di.B)))
		in.HasDst = true
		in.Dst = VarRef{Reg: di.A, Type: t}
		setArgs1(in, reg(di.A))
		in.TypeRef = t
		return in
	case 0x20: // instance-of
		in.Op = OpInstanceOf
		in.HasDst = true
		in.Dst = VarRef{Reg: di.A, Type: TBoolean}
		setArgs1(in, reg(di.B))
		in.TypeRef = TypeFromDesc(f.TypeDescriptor(uint32(di.C)))
		return in
	case 0x21: // array-length
		in.Op = OpArrayLen
		in.HasDst = true
		in.Dst = VarRef{Reg: di.A, Type: TInt}
		setArgs1(in, reg(di.B))
		return in
	case 0x22: // new-instance
		in.Op = OpNewInstance
		t := TypeFromDesc(f.TypeDescriptor(uint32(di.B)))
		in.HasDst = true
		in.Dst = VarRef{Reg: di.A, Type: t}
		in.TypeRef = t
		return in
	case 0x23: // new-array
		in.Op = OpNewArray
		t := TypeFromDesc(f.TypeDescriptor(uint32(di.C)))
		in.HasDst = true
		in.Dst = VarRef{Reg: di.A, Type: t}
		setArgs1(in, reg(di.B))
		in.TypeRef = t
		return in
	case 0x24, 0x25: // filled-new-array, filled-new-array/range
		in.Op = OpFilledNewArray
		in.TypeRef = TypeFromDesc(f.TypeDescriptor(uint32(di.B)))
		in.Args = extractInvokeArgs(di)
		return in
	case 0x26: // fill-array-data
		in.Op = OpFillArrayData
		setArgs1(in, reg(di.A))
		if di.Target >= 0 {
			if ap, ok := f.ReadArrayPayload(m.Code, uint32(di.Target)); ok {
				in.ArrayData = ap
			}
		}
		return in
	case 0x27: // throw
		in.Op = OpThrow
		setArgs1(in, reg(di.A))
		return in

	// Branches
	case 0x28, 0x29, 0x2a: // goto*
		in.Op = OpGoto
		in.IntLit = int64(di.Target)
		return in
	case 0x2b, 0x2c: // packed-switch, sparse-switch
		in.Op = OpSwitch
		setArgs1(in, reg(di.A))
		in.Switch = switches[di.PC]
		return in

	// Comparisons
	case 0x2d, 0x2e, 0x2f, 0x30, 0x31:
		in.Op = OpCmp
		in.HasDst = true
		in.Dst = VarRef{Reg: di.A, Type: TInt}
		setArgs2(in, reg(di.B), reg(di.C))
		switch di.Op {
		case 0x2d:
			in.SubOp = "cmpl-float"
			in.Args[0].Type = TFloat
			in.Args[1].Type = TFloat
		case 0x2e:
			in.SubOp = "cmpg-float"
			in.Args[0].Type = TFloat
			in.Args[1].Type = TFloat
		case 0x2f:
			in.SubOp = "cmpl-double"
			in.Args[0].Type = TDouble
			in.Args[1].Type = TDouble
		case 0x30:
			in.SubOp = "cmpg-double"
			in.Args[0].Type = TDouble
			in.Args[1].Type = TDouble
		case 0x31:
			in.SubOp = "cmp-long"
			in.Args[0].Type = TLong
			in.Args[1].Type = TLong
		}
		return in

	// Conditional jumps
	case 0x32, 0x33, 0x34, 0x35, 0x36, 0x37:
		in.Op = OpIf
		in.Cond = CondOp(di.Op - 0x32)
		setArgs2(in, reg(di.A), reg(di.B))
		in.IntLit = int64(di.Target)
		return in
	case 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d:
		in.Op = OpIf
		in.Cond = CondOp(di.Op - 0x38)
		in.HasLit = true
		setArgs1(in, reg(di.A))
		in.IntLit = int64(di.Target)
		return in

	// Array get/put
	case 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a:
		in.Op = OpArrayGet
		in.HasDst = true
		in.Dst = VarRef{Reg: di.A, Type: arrayOpType(di.Op - 0x44)}
		setArgs2(in, reg(di.B), reg(di.C))
		return in
	case 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51:
		in.Op = OpArrayPut
		setArgs3(in, reg(di.B), reg(di.C), VarRef{Reg: di.A, Type: arrayOpType(di.Op - 0x4b)})
		return in

	// Instance field get/put
	case 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58:
		fld := f.Field(uint32(di.C))
		in.Op = OpInstanceGet
		in.HasDst = true
		in.Dst = VarRef{Reg: di.A, Type: TypeFromDesc(fld.Type)}
		setArgs1(in, VarRef{Reg: di.B, Type: TypeFromDesc(fld.Class)})
		in.FieldRef = fld
		return in
	case 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f:
		fld := f.Field(uint32(di.C))
		in.Op = OpInstancePut
		setArgs2(in, VarRef{Reg: di.B, Type: TypeFromDesc(fld.Class)}, VarRef{Reg: di.A, Type: TypeFromDesc(fld.Type)})
		in.FieldRef = fld
		return in

	// Static field get/put
	case 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66:
		fld := f.Field(uint32(di.B))
		in.Op = OpStaticGet
		in.HasDst = true
		in.Dst = VarRef{Reg: di.A, Type: TypeFromDesc(fld.Type)}
		in.FieldRef = fld
		return in
	case 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d:
		fld := f.Field(uint32(di.B))
		in.Op = OpStaticPut
		setArgs1(in, VarRef{Reg: di.A, Type: TypeFromDesc(fld.Type)})
		in.FieldRef = fld
		return in

	// Invoke-custom (DEX v038+: LambdaMetafactory, StringConcatFactory)
	case 0xfc, 0xfd:
		in.Op = OpInvoke
		in.InvokeKind = InvokeCustom
		cs := f.CallSiteAt(uint32(di.B))
		in.CallSite = cs
		in.MethodRef = dex.MethodID{
			Class:      cs.Bootstrap.MethodRef.Class,
			Name:       cs.MethodName,
			ReturnType: cs.CallProto.ReturnType,
			Params:     cs.CallProto.Params,
		}
		in.Args = extractMethodCallArgs(in, di, InvokeCustom, in.MethodRef)
		return in

	// Invokes
	case 0x6e, 0x6f, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78, 0xfa, 0xfb:
		in.Op = OpInvoke
		mth := f.Method(uint32(di.B))
		in.MethodRef = mth
		switch di.Op {
		case 0x6e, 0x74:
			in.InvokeKind = InvokeVirtual
		case 0x6f, 0x75:
			in.InvokeKind = InvokeSuper
		case 0x70, 0x76:
			in.InvokeKind = InvokeDirect
		case 0x71, 0x77:
			in.InvokeKind = InvokeStatic
		case 0x72, 0x78:
			in.InvokeKind = InvokeInterface
		case 0xfa, 0xfb:
			in.InvokeKind = InvokePolymorphic
		}
		in.Args = extractMethodCallArgs(in, di, in.InvokeKind, mth)
		return in

	// Unary ops
	case 0x7b, 0x7c, 0x7d, 0x7e, 0x7f, 0x80:
		in.Op = OpUnary
		in.HasDst = true
		var t Type
		switch di.Op {
		case 0x7b:
			in.SubOp, t = "-", TInt
		case 0x7c:
			in.SubOp, t = "~", TInt
		case 0x7d:
			in.SubOp, t = "-", TLong
		case 0x7e:
			in.SubOp, t = "~", TLong
		case 0x7f:
			in.SubOp, t = "-", TFloat
		case 0x80:
			in.SubOp, t = "-", TDouble
		}
		in.Dst = VarRef{Reg: di.A, Type: t}
		setArgs1(in, VarRef{Reg: di.B, Type: t})
		return in

	// Primitive casts
	case 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f:
		in.Op = OpCast
		srcT, dstT := castTypes(di.Op)
		in.HasDst = true
		in.Dst = VarRef{Reg: di.A, Type: dstT}
		in.TypeRef = dstT
		setArgs1(in, VarRef{Reg: di.B, Type: srcT})
		return in

	// Binary ops (3-reg: 0x90..0xaf)
	case 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a,
		0x9b, 0x9c, 0x9d, 0x9e, 0x9f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5,
		0xa6, 0xa7, 0xa8, 0xa9, 0xaa,
		0xab, 0xac, 0xad, 0xae, 0xaf:
		sub, opT, rhsT := binopMeta(di.Op)
		in.Op = OpBinary
		in.SubOp = sub
		in.HasDst = true
		in.Dst = VarRef{Reg: di.A, Type: opT}
		setArgs2(in, VarRef{Reg: di.B, Type: opT}, VarRef{Reg: di.C, Type: rhsT})
		return in

	// Binary 2addr ops (0xb0..0xcf)
	case 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba,
		0xbb, 0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5,
		0xc6, 0xc7, 0xc8, 0xc9, 0xca,
		0xcb, 0xcc, 0xcd, 0xce, 0xcf:
		sub, opT, rhsT := binopMeta(di.Op - 0x20)
		in.Op = OpBinary
		in.SubOp = sub
		in.HasDst = true
		in.Dst = VarRef{Reg: di.A, Type: opT}
		setArgs2(in, VarRef{Reg: di.A, Type: opT}, VarRef{Reg: di.B, Type: rhsT})
		return in

	// Binary lit16 / lit8 ops (0xd0..0xe2)
	case 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
		0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf, 0xe0, 0xe1, 0xe2:
		sub, isRsub := binopLitMeta(di.Op)
		in.Op = OpBinary
		in.SubOp = sub
		in.HasDst = true
		in.Dst = VarRef{Reg: di.A, Type: TInt}
		in.HasLit = true
		in.IntLit = int64(di.C)
		if isRsub {
			in.StrLit = "rsub" // lit - reg
		}
		setArgs1(in, VarRef{Reg: di.B, Type: TInt})
		return in
	}
	// Unknown opcode: unwind slab slot
	m.insnSlab = m.insnSlab[:len(m.insnSlab)-1]
	return nil
}

func extractInvokeArgs(di dex.DecodedInsn) []VarRef {
	if di.IsRange {
		cnt := int(di.A)
		res := make([]VarRef, cnt)
		for i := 0; i < cnt; i++ {
			res[i] = VarRef{Reg: di.C + int32(i)}
		}
		return res
	}
	cnt := int(di.ArgCnt)
	if cnt > 5 {
		cnt = 5
	}
	res := make([]VarRef, cnt)
	for i := 0; i < cnt; i++ {
		res[i] = VarRef{Reg: int32(di.ArgRegs[i])}
	}
	return res
}

// extractMethodCallArgs filters out the second half of wide (long/double) register pairs
// using inlineArgs when <= 3 arguments to avoid heap allocations.
func extractMethodCallArgs(in *Insn, di dex.DecodedInsn, kind InvokeKind, mth dex.MethodID) []VarRef {
	rawCnt := int(di.ArgCnt)
	if di.IsRange {
		rawCnt = int(di.A)
	} else if rawCnt > 5 {
		rawCnt = 5
	}
	rawReg := func(i int) int32 {
		if di.IsRange {
			return di.C + int32(i)
		}
		return int32(di.ArgRegs[i])
	}

	maxArgs := len(mth.Params) + 1
	var out []VarRef
	if maxArgs <= len(in.inlineArgs) {
		out = in.inlineArgs[:0]
	} else {
		out = make([]VarRef, 0, maxArgs)
	}
	idx := 0
	if kind != InvokeStatic && kind != InvokeCustom && idx < rawCnt {
		out = append(out, VarRef{Reg: rawReg(idx), Type: TypeFromDesc(mth.Class)})
		idx++
	}
	for _, pDesc := range mth.Params {
		if idx >= rawCnt {
			break
		}
		out = append(out, VarRef{Reg: rawReg(idx), Type: TypeFromDesc(pDesc)})
		if dex.IsWideDescriptor(pDesc) {
			idx += 2
		} else {
			idx++
		}
	}
	return out
}

func arrayOpType(offset byte) Type {
	switch offset {
	case 0:
		return TUnknown // aget (int or float)
	case 1:
		return TLong // aget-wide (long or double)
	case 2:
		return TObject // aget-object
	case 3:
		return TBoolean
	case 4:
		return TByte
	case 5:
		return TChar
	case 6:
		return TShort
	default:
		return TUnknown
	}
}

func castTypes(op byte) (Type, Type) {
	switch op {
	case 0x81:
		return TInt, TLong
	case 0x82:
		return TInt, TFloat
	case 0x83:
		return TInt, TDouble
	case 0x84:
		return TLong, TInt
	case 0x85:
		return TLong, TFloat
	case 0x86:
		return TLong, TDouble
	case 0x87:
		return TFloat, TInt
	case 0x88:
		return TFloat, TLong
	case 0x89:
		return TFloat, TDouble
	case 0x8a:
		return TDouble, TInt
	case 0x8b:
		return TDouble, TLong
	case 0x8c:
		return TDouble, TFloat
	case 0x8d:
		return TInt, TByte
	case 0x8e:
		return TInt, TChar
	case 0x8f:
		return TInt, TShort
	default:
		return TInt, TInt
	}
}

func binopMeta(op byte) (sub string, opT Type, rhsT Type) {
	intOps := []string{"+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>", ">>>"}
	if op >= 0x90 && op <= 0x9a {
		return intOps[op-0x90], TInt, TInt
	}
	if op >= 0x9b && op <= 0xa5 {
		sub = intOps[op-0x9b]
		rhsT = TLong
		if op >= 0xa3 { // shl-long, shr-long, ushr-long take int shift amount
			rhsT = TInt
		}
		return sub, TLong, rhsT
	}
	if op >= 0xa6 && op <= 0xaa {
		return intOps[op-0xa6], TFloat, TFloat
	}
	if op >= 0xab && op <= 0xaf {
		return intOps[op-0xab], TDouble, TDouble
	}
	return "+", TInt, TInt
}

func binopLitMeta(op byte) (sub string, isRsub bool) {
	switch op {
	case 0xd0, 0xd8:
		return "+", false
	case 0xd1, 0xd9:
		return "-", true // rsub
	case 0xd2, 0xda:
		return "*", false
	case 0xd3, 0xdb:
		return "/", false
	case 0xd4, 0xdc:
		return "%", false
	case 0xd5, 0xdd:
		return "&", false
	case 0xd6, 0xde:
		return "|", false
	case 0xd7, 0xdf:
		return "^", false
	case 0xe0:
		return "<<", false
	case 0xe1:
		return ">>", false
	case 0xe2:
		return ">>>", false
	default:
		return "+", false
	}
}
