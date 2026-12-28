package axml

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Android typed value data types
const (
	TypeNull             uint8 = 0x00
	TypeReference        uint8 = 0x01
	TypeAttribute        uint8 = 0x02
	TypeString           uint8 = 0x03
	TypeFloat            uint8 = 0x04
	TypeDimension        uint8 = 0x05
	TypeFraction         uint8 = 0x06
	TypeDynamicReference uint8 = 0x07
	TypeDynamicAttribute uint8 = 0x08
	TypeIntDec           uint8 = 0x10
	TypeIntHex           uint8 = 0x11
	TypeIntBoolean       uint8 = 0x12
	TypeIntColorARGB8    uint8 = 0x1c
	TypeIntColorRGB8     uint8 = 0x1d
	TypeIntColorARGB4    uint8 = 0x1e
	TypeIntColorRGB4     uint8 = 0x1f
)

const (
	entryFlagComplex uint16 = 0x0001
	typeFlagSparse   uint8  = 0x01
	typeFlagOffset16 uint8  = 0x02
	noEntry32        uint32 = 0xffffffff
)

// ResourceEntry stores one decoded resource table entry (simple value or complex bag).
type ResourceEntry struct {
	ID        uint32
	TypeName  string
	Name      string
	ValType   uint8
	ValData   uint32
	StrVal    string // resolved string when ValType == TypeString
	IsComplex bool
	BagParent uint32
	BagItems  []BagItem
}

// ResourceTable holds parsed resources.arsc metadata and fast ID lookup maps.
type ResourceTable struct {
	PackageName string
	PackageID   uint32
	GlobalPool  *StringPool
	ByID        map[uint32]ResourceEntry
	Entries     []ResourceEntry
}

// ParseARSC parses an Android resources.arsc binary buffer.
func ParseARSC(data []byte) (*ResourceTable, error) {
	if len(data) < 12 {
		return nil, fmt.Errorf("resources.arsc too small (%d bytes)", len(data))
	}
	le := binary.LittleEndian
	chunkType := le.Uint16(data[0:2])
	headerSize := int(le.Uint16(data[2:4]))
	if chunkType != ResTableType {
		return nil, fmt.Errorf("expected RES_TABLE_TYPE (0x0002), got 0x%04x", chunkType)
	}
	if headerSize < 12 || headerSize > len(data) {
		return nil, fmt.Errorf("invalid resources.arsc header size %d", headerSize)
	}

	rt := &ResourceTable{
		ByID: make(map[uint32]ResourceEntry, 512),
	}

	pos := headerSize
	for pos+8 <= len(data) {
		cType := le.Uint16(data[pos : pos+2])
		cSizeU32 := le.Uint32(data[pos+4 : pos+8])
		if cSizeU32 < 8 || uint64(pos)+uint64(cSizeU32) > uint64(len(data)) {
			break
		}
		cSize := int(cSizeU32)
		chunk := data[pos : pos+cSize]
		switch cType {
		case ResStringPoolType:
			sp, err := ParseStringPool(chunk)
			if err != nil {
				return nil, err
			}
			rt.GlobalPool = sp
		case ResTablePackageType:
			if err := rt.parsePackage(chunk); err != nil {
				return nil, err
			}
		}
		pos += cSize
	}
	return rt, nil
}

func (rt *ResourceTable) parsePackage(chunk []byte) error {
	if len(chunk) < 284 {
		return fmt.Errorf("package chunk too small (%d bytes)", len(chunk))
	}
	le := binary.LittleEndian
	headerSize := int(le.Uint16(chunk[2:4]))
	if headerSize < 284 || headerSize > len(chunk) {
		return fmt.Errorf("invalid package header size %d", headerSize)
	}
	pkgID := le.Uint32(chunk[8:12])
	pkgName := DecodeUTF16Fixed(chunk[12:268])
	typeStringsOff := uint64(le.Uint32(chunk[268:272]))
	keyStringsOff := uint64(le.Uint32(chunk[276:280]))

	if rt.PackageName == "" {
		rt.PackageName = pkgName
		rt.PackageID = pkgID
	}

	var typePool, keyPool *StringPool
	if typeStringsOff > 0 && typeStringsOff+8 <= uint64(len(chunk)) {
		tsSize := uint64(le.Uint32(chunk[typeStringsOff+4 : typeStringsOff+8]))
		if tsSize >= 28 && typeStringsOff+tsSize <= uint64(len(chunk)) {
			typePool, _ = ParseStringPool(chunk[typeStringsOff : typeStringsOff+tsSize])
		}
	}
	if keyStringsOff > 0 && keyStringsOff+8 <= uint64(len(chunk)) {
		ksSize := uint64(le.Uint32(chunk[keyStringsOff+4 : keyStringsOff+8]))
		if ksSize >= 28 && keyStringsOff+ksSize <= uint64(len(chunk)) {
			keyPool, _ = ParseStringPool(chunk[keyStringsOff : keyStringsOff+ksSize])
		}
	}

	pos := headerSize
	for pos+8 <= len(chunk) {
		cType := le.Uint16(chunk[pos : pos+2])
		cSizeU32 := le.Uint32(chunk[pos+4 : pos+8])
		if cSizeU32 < 8 || uint64(pos)+uint64(cSizeU32) > uint64(len(chunk)) {
			break
		}
		cSize := int(cSizeU32)
		sub := chunk[pos : pos+cSize]
		if cType == ResTableTypeType {
			rt.parseTypeChunk(sub, pkgID, typePool, keyPool)
		}
		pos += cSize
	}
	return nil
}

func (rt *ResourceTable) parseTypeChunk(chunk []byte, pkgID uint32, typePool, keyPool *StringPool) {
	if len(chunk) < 20 {
		return
	}
	le := binary.LittleEndian
	headerSize := int(le.Uint16(chunk[2:4]))
	if headerSize < 20 || headerSize > len(chunk) {
		return
	}
	typeID := uint32(chunk[8])
	flags := chunk[9]
	entryCount := le.Uint32(chunk[12:16])
	entriesStartU32 := le.Uint32(chunk[16:20])
	if uint64(entriesStartU32) > uint64(len(chunk)) {
		return
	}
	entriesStart := int(entriesStartU32)

	typeName := fmt.Sprintf("type_%02x", typeID)
	if typePool != nil && typeID > 0 {
		if nm := typePool.Get(typeID - 1); nm != "" {
			typeName = nm
		}
	}

	readEntry := func(entryID uint32, entryOff int) {
		absOff := entriesStart + entryOff
		if absOff < 0 || absOff+8 > len(chunk) {
			return
		}
		eSize := int(le.Uint16(chunk[absOff : absOff+2]))
		if eSize < 8 || absOff+eSize > len(chunk) {
			return
		}
		eFlags := le.Uint16(chunk[absOff+2 : absOff+4])
		keyIdx := le.Uint32(chunk[absOff+4 : absOff+8])

		keyName := fmt.Sprintf("res_%04x", entryID)
		if keyPool != nil {
			if nm := keyPool.Get(keyIdx); nm != "" {
				keyName = nm
			}
		}

		resID := (pkgID << 24) | (typeID << 16) | entryID
		entry := ResourceEntry{
			ID:       resID,
			TypeName: typeName,
			Name:     keyName,
		}

		// Parse either simple Res_value or complex ResTable_map_entry bag (styles/arrays/plurals)
		if (eFlags&entryFlagComplex != 0 || eSize == 16) && absOff+16 <= len(chunk) {
			entry.IsComplex = true
			entry.BagParent = le.Uint32(chunk[absOff+8 : absOff+12])
			bagCount := le.Uint32(chunk[absOff+12 : absOff+16])
			if bagCount > 0 && bagCount < 65536 {
				mapPos := absOff + eSize
				maxPossible := uint32(0)
				if mapPos < len(chunk) {
					maxPossible = uint32((len(chunk) - mapPos) / 12)
				}
				if bagCount > maxPossible {
					bagCount = maxPossible
				}
				entry.BagItems = make([]BagItem, 0, bagCount)
				for b := uint32(0); b < bagCount && mapPos+12 <= len(chunk); b++ {
					bi := BagItem{
						NameID:  le.Uint32(chunk[mapPos : mapPos+4]),
						ValType: chunk[mapPos+7],
						ValData: le.Uint32(chunk[mapPos+8 : mapPos+12]),
					}
					if bi.ValType == TypeString && rt.GlobalPool != nil {
						bi.StrVal = rt.GlobalPool.Get(bi.ValData)
					}
					entry.BagItems = append(entry.BagItems, bi)
					mapPos += 12
				}
			}
		} else if absOff+eSize+8 <= len(chunk) {
			valOff := absOff + eSize
			entry.ValType = chunk[valOff+3]
			entry.ValData = le.Uint32(chunk[valOff+4 : valOff+8])
			if entry.ValType == TypeString && rt.GlobalPool != nil {
				entry.StrVal = rt.GlobalPool.Get(entry.ValData)
			}
		}

		if _, exists := rt.ByID[resID]; !exists {
			rt.ByID[resID] = entry
			rt.Entries = append(rt.Entries, entry)
		}
	}

	if flags&typeFlagSparse != 0 {
		for i := uint32(0); i < entryCount; i++ {
			off := headerSize + int(i)*4
			if off+4 > len(chunk) {
				break
			}
			idx := uint32(le.Uint16(chunk[off : off+2]))
			eOff := int(le.Uint16(chunk[off+2:off+4])) * 4
			readEntry(idx, eOff)
		}
		return
	}

	if flags&typeFlagOffset16 != 0 {
		for i := uint32(0); i < entryCount; i++ {
			off := headerSize + int(i)*2
			if off+2 > len(chunk) {
				break
			}
			v := le.Uint16(chunk[off : off+2])
			if v == 0xffff {
				continue
			}
			readEntry(i, int(v)*4)
		}
		return
	}

	for i := uint32(0); i < entryCount; i++ {
		off := headerSize + int(i)*4
		if off+4 > len(chunk) {
			break
		}
		v := le.Uint32(chunk[off : off+4])
		if v == noEntry32 {
			continue
		}
		readEntry(i, int(v))
	}
}

// ResolveJavaR returns "R.<type>.<name>" for a resource ID (used by the Java decompiler).
func (rt *ResourceTable) ResolveJavaR(id uint32) (string, bool) {
	if rt == nil {
		return "", false
	}
	e, ok := rt.ByID[id]
	if !ok {
		return "", false
	}
	return fmt.Sprintf("R.%s.%s", e.TypeName, e.Name), true
}

// ResolveXMLRef returns "@<type>/<name>" (or "@android:..." / hex fallback).
func (rt *ResourceTable) ResolveXMLRef(id uint32) string {
	if id == 0 {
		return "@null"
	}
	if rt != nil {
		if e, ok := rt.ByID[id]; ok {
			return fmt.Sprintf("@%s/%s", e.TypeName, e.Name)
		}
	}
	if id>>24 == 0x01 {
		return fmt.Sprintf("@android:0x%08x", id)
	}
	return fmt.Sprintf("@0x%08x", id)
}

// FormatTypedValue formats an Android Res_value (type + uint32 data) into XML text.
func (rt *ResourceTable) FormatTypedValue(valType uint8, data uint32, pool *StringPool) string {
	switch valType {
	case TypeNull:
		return ""
	case TypeReference, TypeDynamicReference:
		return rt.ResolveXMLRef(data)
	case TypeAttribute, TypeDynamicAttribute:
		if rt != nil {
			if e, ok := rt.ByID[data]; ok {
				return fmt.Sprintf("?%s/%s", e.TypeName, e.Name)
			}
		}
		return fmt.Sprintf("?0x%08x", data)
	case TypeString:
		if pool != nil {
			return pool.Get(data)
		}
		if rt != nil && rt.GlobalPool != nil {
			return rt.GlobalPool.Get(data)
		}
		return ""
	case TypeFloat:
		return fmt.Sprintf("%g", math.Float32frombits(data))
	case TypeDimension:
		return formatComplex(data, false)
	case TypeFraction:
		return formatComplex(data, true)
	case TypeIntDec:
		return fmt.Sprintf("%d", int32(data))
	case TypeIntHex:
		return fmt.Sprintf("0x%x", data)
	case TypeIntBoolean:
		if data != 0 {
			return "true"
		}
		return "false"
	case TypeIntColorARGB8:
		return fmt.Sprintf("#%08x", data)
	case TypeIntColorRGB8:
		return fmt.Sprintf("#%06x", data&0xffffff)
	case TypeIntColorARGB4:
		return fmt.Sprintf("#%04x", data&0xffff)
	case TypeIntColorRGB4:
		return fmt.Sprintf("#%03x", data&0xfff)
	default:
		return fmt.Sprintf("0x%x", data)
	}
}

var radixMults = [4]float64{
	1.0 / (1 << 8),
	1.0 / (1 << 15),
	1.0 / (1 << 23),
	1.0 / (1 << 31),
}

func formatComplex(data uint32, isFraction bool) string {
	mantissa := float64(int32(data) & ^0xff)
	radix := (data >> 4) & 0x3
	val := mantissa * radixMults[radix]
	unit := data & 0xf
	if isFraction {
		val *= 100.0
		if unit == 1 {
			return fmt.Sprintf("%g%%p", val)
		}
		return fmt.Sprintf("%g%%", val)
	}
	units := []string{"px", "dp", "sp", "pt", "in", "mm"}
	u := "px"
	if int(unit) < len(units) {
		u = units[unit]
	}
	return fmt.Sprintf("%g%s", val, u)
}

// WriteValuesXML writes res/values/{strings,colors,dimens,integers,bools,public,styles,arrays,plurals}.xml into outDir.
func (rt *ResourceTable) WriteValuesXML(outDir string) error {
	_, err := rt.WriteValuesXMLCount(outDir)
	return err
}

// WriteValuesXMLCount writes res/values/*.xml files into outDir and returns the exact count of files written.
func (rt *ResourceTable) WriteValuesXMLCount(outDir string) (int, error) {
	if rt == nil || len(rt.Entries) == 0 {
		return 0, nil
	}
	valuesDir := filepath.Join(outDir, "res", "values")
	if err := os.MkdirAll(valuesDir, 0o755); err != nil {
		return 0, err
	}

	written := 0
	byType := make(map[string][]ResourceEntry)
	for _, e := range rt.Entries {
		byType[e.TypeName] = append(byType[e.TypeName], e)
	}

	// Emit public.xml with all resource IDs
	{
		var buf bytes.Buffer
		buf.WriteString("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<resources>\n")
		sorted := append([]ResourceEntry(nil), rt.Entries...)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
		for _, e := range sorted {
			fmt.Fprintf(&buf, "    <public type=\"%s\" name=\"%s\" id=\"0x%08x\" />\n",
				escapeXMLAttr(e.TypeName), escapeXMLAttr(e.Name), e.ID)
		}
		buf.WriteString("</resources>\n")
		if err := os.WriteFile(filepath.Join(valuesDir, "public.xml"), buf.Bytes(), 0o644); err != nil {
			return written, err
		}
		written++
	}

	// Emit simple typed value XML files
	simpleFiles := map[string]struct {
		file string
		tag  string
	}{
		"string":  {"strings.xml", "string"},
		"color":   {"colors.xml", "color"},
		"dimen":   {"dimens.xml", "dimen"},
		"integer": {"integers.xml", "integer"},
		"bool":    {"bools.xml", "bool"},
		"id":      {"ids.xml", "item"},
	}

	for rType, cfg := range simpleFiles {
		list := byType[rType]
		if len(list) == 0 {
			continue
		}
		var buf bytes.Buffer
		buf.WriteString("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<resources>\n")
		for _, e := range list {
			if cfg.tag == "item" {
				fmt.Fprintf(&buf, "    <item type=\"id\" name=\"%s\" />\n", escapeXMLAttr(e.Name))
				continue
			}
			val := e.StrVal
			if e.ValType != TypeString {
				val = rt.FormatTypedValue(e.ValType, e.ValData, rt.GlobalPool)
			}
			fmt.Fprintf(&buf, "    <%s name=\"%s\">%s</%s>\n",
				cfg.tag, escapeXMLAttr(e.Name), escapeXMLText(val), cfg.tag)
		}
		buf.WriteString("</resources>\n")
		if err := os.WriteFile(filepath.Join(valuesDir, cfg.file), buf.Bytes(), 0o644); err != nil {
			return written, err
		}
		written++
	}

	// Emit complex bag files (styles.xml, arrays.xml, plurals.xml)
	bagCount, err := rt.writeBagValuesXMLCount(valuesDir, byType)
	written += bagCount
	return written, err
}

func escapeXMLAttr(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}

func escapeXMLText(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return strings.ReplaceAll(buf.String(), "\n", `\n`)
}
