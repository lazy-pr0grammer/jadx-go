package ir

import "github.com/skylot/jadx/jadx-go/pkg/clsp"

// InferTypes runs fixed-point forward & backward type constraint propagation across
// all SSA variables, resolving Dalvik's untyped constants (0 -> null/false/0/0.0f)
// and float/double constant bit patterns accurately.
func InferTypes(m *MethodIR) {
	if len(m.Blocks) == 0 {
		return
	}
	retType := TypeFromDesc(m.Method.ReturnType)

	// Mark constants on SSAVarInfo
	for _, bb := range m.Blocks {
		for _, ins := range bb.Insns {
			if ins.Dead || !ins.HasDst {
				continue
			}
			v := m.Var(ins.Dst.SSA)
			if v == nil {
				continue
			}
			if ins.Dst.Type.Kind != TypeUnknown && v.Type.Kind == TypeUnknown {
				v.Type = ins.Dst.Type
			}
			switch ins.Op {
			case OpConstInt:
				v.ConstSet = true
				v.ConstOp = OpConstInt
				v.ConstInt = ins.IntLit
			case OpConstStr:
				v.ConstSet = true
				v.ConstOp = OpConstStr
				v.ConstStr = ins.StrLit
				v.Type = TString
			}
		}
	}

	refine := func(id int32, candidate Type) bool {
		if candidate.Kind == TypeUnknown || candidate.Kind == TypeVoid {
			return false
		}
		v := m.Var(id)
		if v == nil || v.IsParam || v.IsThis {
			return false
		}
		if v.Type.Kind == TypeUnknown {
			v.Type = candidate
			return true
		}
		// Refine untyped 0/1 constants ONLY when single-use so shared constant registers
		// don't get polluted (e.g. `0` used as both int and boolean). Multi-use constants
		// are formatted with each use-site's expected type during codegen.
		if v.ConstSet && v.ConstOp == OpConstInt && (v.UseCount <= 1 || (candidate.Kind == TypeFloat && v.ConstInt != 0)) {
			if v.Type.Kind == TypeInt {
				if candidate.Kind == TypeBoolean && (v.ConstInt == 0 || v.ConstInt == 1) {
					v.Type = TBoolean
					return true
				}
				if candidate.IsRef() && v.ConstInt == 0 {
					v.Type = candidate
					return true
				}
				if candidate.Kind == TypeFloat {
					v.Type = TFloat
					return true
				}
				if candidate.Kind == TypeChar || candidate.Kind == TypeByte || candidate.Kind == TypeShort {
					v.Type = candidate
					return true
				}
			}
			if v.Type.Kind == TypeLong && candidate.Kind == TypeDouble {
				v.Type = TDouble
				return true
			}
		}
		// Refine generic Object to a more specific object/array type
		if v.Type.Kind == TypeObject && v.Type.Desc == "Ljava/lang/Object;" &&
			(candidate.Kind == TypeArray || (candidate.Kind == TypeObject && candidate.Desc != "Ljava/lang/Object;")) {
			v.Type = candidate
			return true
		}
		// Refine TypeNull to concrete ref type
		if v.Type.Kind == TypeNull && (candidate.Kind == TypeObject || candidate.Kind == TypeArray) {
			v.Type = candidate
			return true
		}
		return false
	}

	// Fixed-point propagation (max 8 iterations to guarantee linear-time termination)
	for iter := 0; iter < 8; iter++ {
		changed := false
		for _, bb := range m.Blocks {
			for _, ins := range bb.Insns {
				if ins.Dead {
					continue
				}
				switch ins.Op {
				case OpReturn:
					if len(ins.Args) == 1 && retType.Kind != TypeVoid {
						if refine(ins.Args[0].SSA, retType) {
							changed = true
						}
					}
				case OpInvoke:
					if ins.HasDst {
						if refine(ins.Dst.SSA, TypeFromDesc(ins.MethodRef.ReturnType)) {
							changed = true
						}
					}
					for _, a := range ins.Args {
						if a.Type.Kind != TypeUnknown {
							if refine(a.SSA, a.Type) {
								changed = true
							}
						}
					}
				case OpConstructor:
					if ins.HasDst {
						if refine(ins.Dst.SSA, ins.TypeRef) {
							changed = true
						}
					}
					for i, a := range ins.Args {
						if i < len(ins.MethodRef.Params) {
							if refine(a.SSA, TypeFromDesc(ins.MethodRef.Params[i])) {
								changed = true
							}
						}
					}
				case OpInstanceGet:
					if ins.HasDst {
						if refine(ins.Dst.SSA, TypeFromDesc(ins.FieldRef.Type)) {
							changed = true
						}
					}
					if len(ins.Args) >= 1 {
						if refine(ins.Args[0].SSA, TypeFromDesc(ins.FieldRef.Class)) {
							changed = true
						}
					}
				case OpInstancePut:
					if len(ins.Args) >= 2 {
						if refine(ins.Args[0].SSA, TypeFromDesc(ins.FieldRef.Class)) {
							changed = true
						}
						if refine(ins.Args[1].SSA, TypeFromDesc(ins.FieldRef.Type)) {
							changed = true
						}
					}
				case OpStaticGet:
					if ins.HasDst {
						if refine(ins.Dst.SSA, TypeFromDesc(ins.FieldRef.Type)) {
							changed = true
						}
					}
				case OpStaticPut:
					if len(ins.Args) >= 1 {
						if refine(ins.Args[0].SSA, TypeFromDesc(ins.FieldRef.Type)) {
							changed = true
						}
					}
				case OpArrayGet:
					if len(ins.Args) >= 2 {
						if refine(ins.Args[1].SSA, TInt) {
							changed = true
						}
						if arrVar := m.Var(ins.Args[0].SSA); arrVar != nil && arrVar.Type.Kind == TypeArray {
							if refine(ins.Dst.SSA, arrVar.Type.ElemType()) {
								changed = true
							}
						}
					}
				case OpArrayPut:
					if len(ins.Args) >= 3 {
						if refine(ins.Args[1].SSA, TInt) {
							changed = true
						}
						if arrVar := m.Var(ins.Args[0].SSA); arrVar != nil && arrVar.Type.Kind == TypeArray {
							if refine(ins.Args[2].SSA, arrVar.Type.ElemType()) {
								changed = true
							}
						}
					}
				case OpNewArray:
					if len(ins.Args) >= 1 {
						if refine(ins.Args[0].SSA, TInt) {
							changed = true
						}
					}
				case OpFilledNewArray:
					if ins.HasDst {
						if refine(ins.Dst.SSA, ins.TypeRef) {
							changed = true
						}
					}
					elemT := ins.TypeRef.ElemType()
					for _, a := range ins.Args {
						if refine(a.SSA, elemT) {
							changed = true
						}
					}
				case OpBinary, OpUnary, OpCmp:
					for _, a := range ins.Args {
						if a.Type.Kind != TypeUnknown {
							if refine(a.SSA, a.Type) {
								changed = true
							}
						}
					}
					if ins.HasDst && ins.Dst.Type.Kind != TypeUnknown {
						if refine(ins.Dst.SSA, ins.Dst.Type) {
							changed = true
						}
					}
				case OpCast:
					if len(ins.Args) == 1 && ins.Args[0].Type.Kind != TypeUnknown {
						if refine(ins.Args[0].SSA, ins.Args[0].Type) {
							changed = true
						}
					}
					if ins.HasDst {
						if refine(ins.Dst.SSA, ins.TypeRef) {
							changed = true
						}
					}
				case OpCheckCast:
					if ins.HasDst {
						if refine(ins.Dst.SSA, ins.TypeRef) {
							changed = true
						}
					}
				case OpIf:
					if !ins.HasLit && len(ins.Args) == 2 {
						v0 := m.Var(ins.Args[0].SSA)
						v1 := m.Var(ins.Args[1].SSA)
						if v0 != nil && v1 != nil {
							if v0.Type.Kind != TypeUnknown {
								if refine(v1.ID, v0.Type) {
									changed = true
								}
							}
							if v1.Type.Kind != TypeUnknown {
								if refine(v0.ID, v1.Type) {
									changed = true
								}
							}
						}
					}
				case OpPhi:
					// Merge phi operand types into dst and back-propagate dst into untyped operands.
					// Skip untyped 0/1 constants when computing merged type if another operand is boolean/ref!
					var merged Type
					hasNonConst := false
					for _, a := range ins.Args {
						if av := m.Var(a.SSA); av != nil && av.Type.Kind != TypeUnknown {
							if av.ConstSet && av.ConstOp == OpConstInt && (av.ConstInt == 0 || av.ConstInt == 1) {
								continue
							}
							merged = mergeTypes(merged, av.Type, m.Clsp)
							hasNonConst = true
						}
					}
					if !hasNonConst {
						for _, a := range ins.Args {
							if av := m.Var(a.SSA); av != nil && av.Type.Kind != TypeUnknown {
								merged = mergeTypes(merged, av.Type, m.Clsp)
							}
						}
					}
					if merged.Kind != TypeUnknown {
						if refine(ins.Dst.SSA, merged) {
							changed = true
						}
					}
					if dv := m.Var(ins.Dst.SSA); dv != nil && dv.Type.Kind != TypeUnknown {
						for _, a := range ins.Args {
							if refine(a.SSA, dv.Type) {
								changed = true
							}
						}
					}
				}
			}
		}
		if !changed {
			break
		}
	}

	// Finalize: convert OpConstInt -> OpConstFloat / OpConstDouble / OpConstNull when inferred!
	for _, bb := range m.Blocks {
		for _, ins := range bb.Insns {
			if ins.Dead || !ins.HasDst {
				continue
			}
			v := m.Var(ins.Dst.SSA)
			if v == nil {
				continue
			}
			if v.Type.Kind == TypeUnknown {
				v.Type = TInt
			}
			ins.Dst.Type = v.Type

			if ins.Op == OpConstInt {
				narrow := v.UseCount <= 1
				if !narrow && (v.Type.Kind == TypeFloat || v.Type.Kind == TypeDouble) {
					narrow = true
				}
				if narrow {
					switch v.Type.Kind {
					case TypeFloat:
						ins.Op = OpConstFloat
						ins.FloatLit = BitsToFloat32(ins.IntLit)
					case TypeDouble:
						ins.Op = OpConstDouble
						ins.FloatLit = BitsToFloat64(ins.IntLit)
					case TypeObject, TypeArray, TypeNull:
						if ins.IntLit == 0 {
							ins.Op = OpConstNull
						}
					}
				}
			}
		}
	}
}

func mergeTypes(a, b Type, graph *clsp.Graph) Type {
	if a.Kind == TypeUnknown {
		return b
	}
	if b.Kind == TypeUnknown {
		return a
	}
	if a.Kind == b.Kind && a.Desc == b.Desc {
		return a
	}
	if a.Kind == TypeNull {
		return b
	}
	if b.Kind == TypeNull {
		return a
	}
	if a.IsRef() && b.IsRef() {
		if graph != nil && a.Kind == TypeObject && b.Kind == TypeObject && a.Desc != "" && b.Desc != "" {
			return TypeFromDesc(graph.CommonAncestor(a.Desc, b.Desc))
		}
		return TObject
	}
	if a.IsIntLike() && b.IsIntLike() {
		return TInt
	}
	return a
}
