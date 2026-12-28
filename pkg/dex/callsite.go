package dex

// MethodHandleType identifies the target kind of a DEX method_handle_item.
type MethodHandleType uint16

const (
	MHStaticPut         MethodHandleType = 0x00
	MHStaticGet         MethodHandleType = 0x01
	MHInstancePut       MethodHandleType = 0x02
	MHInstanceGet       MethodHandleType = 0x03
	MHInvokeStatic      MethodHandleType = 0x04
	MHInvokeInstance    MethodHandleType = 0x05
	MHInvokeConstructor MethodHandleType = 0x06
	MHInvokeDirect      MethodHandleType = 0x07
	MHInvokeInterface   MethodHandleType = 0x08
)

// MethodHandle represents a decoded DEX method_handle_item.
type MethodHandle struct {
	Type      MethodHandleType
	FieldRef  FieldID
	MethodRef MethodID
}

// CallSite represents a decoded DEX call_site_item (used by invoke-custom / LambdaMetafactory).
type CallSite struct {
	Bootstrap   MethodHandle
	MethodName  string
	CallProto   ProtoID
	SAMProto    ProtoID
	ImplHandle  MethodHandle
	InstProto   ProtoID
	ExtraValues []EncodedValue
	Valid       bool
}

const (
	mapTypeCallSiteIDItem   uint16 = 0x0007
	mapTypeMethodHandleItem uint16 = 0x0008
)

// parseMapList scans map_list to locate optional DEX v038+ call_site_ids and method_handles sections.
func (f *File) parseMapList() {
	off := f.Header.MapOff
	if off == 0 || int(off)+4 > len(f.Data) {
		return
	}
	size := f.u32(off)
	if size > 256 || int(off)+4+int(size)*12 > len(f.Data) {
		return
	}
	for i := uint32(0); i < size; i++ {
		itemOff := off + 4 + i*12
		itemType := f.u16(itemOff)
		itemSize := f.u32(itemOff + 4)
		sectionOff := f.u32(itemOff + 8)
		switch itemType {
		case mapTypeCallSiteIDItem:
			f.Header.CallSiteIDsSize = itemSize
			f.Header.CallSiteIDsOff = sectionOff
		case mapTypeMethodHandleItem:
			f.Header.MethodHandlesSz = itemSize
			f.Header.MethodHandlesOff = sectionOff
		}
	}
}

// MethodHandleAt decodes method_handles[idx].
func (f *File) MethodHandleAt(idx uint32) (MethodHandle, bool) {
	if f.Header.MethodHandlesOff == 0 || idx >= f.Header.MethodHandlesSz {
		return MethodHandle{}, false
	}
	off := f.Header.MethodHandlesOff + idx*8
	if int(off)+8 > len(f.Data) {
		return MethodHandle{}, false
	}
	mhType := MethodHandleType(f.u16(off))
	refID := uint32(f.u16(off + 4))
	mh := MethodHandle{Type: mhType}
	if mhType <= MHInstanceGet {
		mh.FieldRef = f.Field(refID)
	} else {
		mh.MethodRef = f.Method(refID)
	}
	return mh, true
}

// CallSiteAt decodes call_site_ids[idx] (for invoke-custom / LambdaMetafactory / StringConcatFactory).
func (f *File) CallSiteAt(idx uint32) CallSite {
	if f.Header.CallSiteIDsOff == 0 || idx >= f.Header.CallSiteIDsSize {
		return CallSite{}
	}
	csDataOff := f.u32(f.Header.CallSiteIDsOff + idx*4)
	if csDataOff == 0 || int(csDataOff) >= len(f.Data) {
		return CallSite{}
	}
	vals, _ := f.parseEncodedArray(int(csDataOff))
	if len(vals) < 3 {
		return CallSite{}
	}
	cs := CallSite{Valid: true}
	if vals[0].Type == ValueMethodHandle {
		if mh, ok := f.MethodHandleAt(uint32(vals[0].IntVal)); ok {
			cs.Bootstrap = mh
		}
	}
	if vals[1].Type == ValueString {
		cs.MethodName = vals[1].StrVal
	}
	if vals[2].Type == ValueMethodType {
		cs.CallProto = f.Proto(uint32(vals[2].IntVal))
	}
	if len(vals) >= 4 && vals[3].Type == ValueMethodType {
		cs.SAMProto = f.Proto(uint32(vals[3].IntVal))
	}
	if len(vals) >= 5 && vals[4].Type == ValueMethodHandle {
		if mh, ok := f.MethodHandleAt(uint32(vals[4].IntVal)); ok {
			cs.ImplHandle = mh
		}
	}
	if len(vals) >= 6 && vals[5].Type == ValueMethodType {
		cs.InstProto = f.Proto(uint32(vals[5].IntVal))
	}
	if len(vals) > 3 {
		cs.ExtraValues = vals[3:]
	}
	return cs
}
