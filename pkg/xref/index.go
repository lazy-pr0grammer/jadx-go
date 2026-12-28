package xref

import (
	"fmt"
	"strings"

	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

// Hit describes one search or cross-reference match returned by the streaming scanner.
type Hit struct {
	Kind     string // "class", "method", "field", "string", "call", "field-ref", "type-ref"
	Location string // enclosing class/method
	Detail   string // matched symbol or literal
}

// SearchBundle streams every DEX file in bundle (zero persistent graph retention)
// to locate classes, methods, fields, and strings matching query (case-insensitive substring).
func SearchBundle(bundle *dex.InputBundle, query string, maxHits int) ([]Hit, error) {
	if maxHits <= 0 {
		maxHits = 200
	}
	lq := strings.ToLower(query)
	var hits []Hit

	err := bundle.ForEachDex(func(_ int, df *dex.File) error {
		if len(hits) >= maxHits {
			return nil
		}
		// 1. Search string pool
		for i := uint32(0); i < df.Header.StringIDsSize && len(hits) < maxHits; i++ {
			s := df.String(i)
			if strings.Contains(strings.ToLower(s), lq) {
				hits = append(hits, Hit{Kind: "string", Location: df.Name, Detail: s})
			}
		}
		// 2. Search class names
		for i := uint32(0); i < df.Header.ClassDefsSize && len(hits) < maxHits; i++ {
			cd := df.ClassDefAt(i)
			cls := dex.DescriptorToJava(df.TypeDescriptor(cd.ClassIdx))
			if strings.Contains(strings.ToLower(cls), lq) {
				hits = append(hits, Hit{Kind: "class", Location: df.Name, Detail: cls})
			}
		}
		// 3. Search method names
		for i := uint32(0); i < df.Header.MethodIDsSize && len(hits) < maxHits; i++ {
			m := df.Method(i)
			full := dex.DescriptorToJava(m.Class) + "." + m.Name
			if strings.Contains(strings.ToLower(full), lq) {
				hits = append(hits, Hit{Kind: "method", Location: df.Name, Detail: full})
			}
		}
		// 4. Search field names
		for i := uint32(0); i < df.Header.FieldIDsSize && len(hits) < maxHits; i++ {
			f := df.Field(i)
			full := dex.DescriptorToJava(f.Class) + "." + f.Name
			if strings.Contains(strings.ToLower(full), lq) {
				hits = append(hits, Hit{Kind: "field", Location: df.Name, Detail: full})
			}
		}
		df.ResetCache()
		return nil
	})
	return hits, err
}

// FindXRefs streams bytecode across all DEX files in bundle to find every caller/reference
// to target (matching class, method, or field substring) while keeping peak RAM bounded to ~1-2 MiB.
func FindXRefs(bundle *dex.InputBundle, target string, maxHits int) ([]Hit, error) {
	if maxHits <= 0 {
		maxHits = 200
	}
	lt := strings.ToLower(target)
	var hits []Hit
	var insnBuf []dex.DecodedInsn

	err := bundle.ForEachDex(func(_ int, df *dex.File) error {
		if len(hits) >= maxHits {
			return nil
		}
		// Pre-filter matching method/field/type pool indices in O(poolSize) using compact bool slices!
		mthMatch := make([]bool, df.Header.MethodIDsSize)
		anyMth := false
		for i := uint32(0); i < df.Header.MethodIDsSize; i++ {
			m := df.Method(i)
			if strings.Contains(strings.ToLower(dex.DescriptorToJava(m.Class)+"."+m.Name), lt) {
				mthMatch[i] = true
				anyMth = true
			}
		}
		fldMatch := make([]bool, df.Header.FieldIDsSize)
		anyFld := false
		for i := uint32(0); i < df.Header.FieldIDsSize; i++ {
			f := df.Field(i)
			if strings.Contains(strings.ToLower(dex.DescriptorToJava(f.Class)+"."+f.Name), lt) {
				fldMatch[i] = true
				anyFld = true
			}
		}
		typeMatch := make([]bool, df.Header.TypeIDsSize)
		anyType := false
		for i := uint32(0); i < df.Header.TypeIDsSize; i++ {
			if strings.Contains(strings.ToLower(dex.DescriptorToJava(df.TypeDescriptor(i))), lt) {
				typeMatch[i] = true
				anyType = true
			}
		}
		if !anyMth && !anyFld && !anyType {
			df.ResetCache()
			return nil
		}

		// Stream method bytecode checking integer indices in O(1)!
		for ci := uint32(0); ci < df.Header.ClassDefsSize && len(hits) < maxHits; ci++ {
			cd := df.ClassDefAt(ci)
			clsName := dex.DescriptorToJava(df.TypeDescriptor(cd.ClassIdx))
			cdata := df.ParseClassData(cd)
			for _, em := range append(cdata.DirectMethods, cdata.VirtualMethods...) {
				if em.CodeOff == 0 || len(hits) >= maxHits {
					continue
				}
				codeItem, ok := df.ParseCodeItem(em.CodeOff)
				if !ok {
					continue
				}
				mthName := clsName + "." + df.Method(em.MethodIdx).Name
				insnBuf = df.DecodeInstructions(codeItem, insnBuf)
				for _, di := range insnBuf {
					if len(hits) >= maxHits {
						break
					}
					switch di.Op {
					case 0x6e, 0x6f, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78: // invoke-*
						if anyMth && di.B >= 0 && uint32(di.B) < df.Header.MethodIDsSize && mthMatch[di.B] {
							m := df.Method(uint32(di.B))
							hits = append(hits, Hit{
								Kind:     "call",
								Location: fmt.Sprintf("%s@0x%x", mthName, di.PC),
								Detail:   dex.DescriptorToJava(m.Class) + "." + m.Name,
							})
						}
					case 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f: // iget/iput
						if anyFld && di.C >= 0 && uint32(di.C) < df.Header.FieldIDsSize && fldMatch[di.C] {
							f := df.Field(uint32(di.C))
							hits = append(hits, Hit{
								Kind:     "field-ref",
								Location: fmt.Sprintf("%s@0x%x", mthName, di.PC),
								Detail:   dex.DescriptorToJava(f.Class) + "." + f.Name,
							})
						}
					case 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d: // sget/sput
						if anyFld && di.B >= 0 && uint32(di.B) < df.Header.FieldIDsSize && fldMatch[di.B] {
							f := df.Field(uint32(di.B))
							hits = append(hits, Hit{
								Kind:     "field-ref",
								Location: fmt.Sprintf("%s@0x%x", mthName, di.PC),
								Detail:   dex.DescriptorToJava(f.Class) + "." + f.Name,
							})
						}
					case 0x1c, 0x1f, 0x22: // const-class, check-cast, new-instance
						if anyType && di.B >= 0 && uint32(di.B) < df.Header.TypeIDsSize && typeMatch[di.B] {
							hits = append(hits, Hit{
								Kind:     "type-ref",
								Location: fmt.Sprintf("%s@0x%x", mthName, di.PC),
								Detail:   dex.DescriptorToJava(df.TypeDescriptor(uint32(di.B))),
							})
						}
					}
				}
			}
		}
		df.ResetCache()
		return nil
	})
	return hits, err
}
