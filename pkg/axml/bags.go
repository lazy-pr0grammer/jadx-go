package axml

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
)

// BagItem represents one name=value pair inside an Android ResTable_map_entry
// (used by styles, arrays, and plurals in resources.arsc).
type BagItem struct {
	NameID  uint32
	ValType uint8
	ValData uint32
	StrVal  string
}

// Android ResTable_map plural quantity constants (AOSP ResourceTypes.h)
var pluralQuantities = map[uint32]string{
	0x01000004: "other",
	0x01000005: "zero",
	0x01000006: "one",
	0x01000007: "two",
	0x01000008: "few",
	0x01000009: "many",
}

// writeBagValuesXMLCount writes res/values/styles.xml, arrays.xml, and plurals.xml and returns count written.
func (rt *ResourceTable) writeBagValuesXMLCount(valuesDir string, byType map[string][]ResourceEntry) (int, error) {
	written := 0
	if len(byType["style"]) > 0 {
		if err := rt.writeStylesXML(valuesDir, byType["style"]); err != nil {
			return written, err
		}
		written++
	}
	if len(byType["array"]) > 0 {
		if err := rt.writeArraysXML(valuesDir, byType["array"]); err != nil {
			return written, err
		}
		written++
	}
	if len(byType["plurals"]) > 0 {
		if err := rt.writePluralsXML(valuesDir, byType["plurals"]); err != nil {
			return written, err
		}
		written++
	}
	return written, nil
}

func (rt *ResourceTable) writeStylesXML(valuesDir string, list []ResourceEntry) error {
	if len(list) == 0 {
		return nil
	}
	var buf bytes.Buffer
	buf.WriteString("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<resources>\n")
	for _, e := range list {
		buf.WriteString("    <style name=\"")
		buf.WriteString(escapeXMLAttr(e.Name))
		buf.WriteByte('"')
		if e.BagParent != 0 {
			parentName := rt.resolveStyleParent(e.BagParent)
			buf.WriteString(" parent=\"")
			buf.WriteString(escapeXMLAttr(parentName))
			buf.WriteByte('"')
		}
		if len(e.BagItems) == 0 {
			buf.WriteString(" />\n")
			continue
		}
		buf.WriteString(">\n")
		for _, item := range e.BagItems {
			attrName := rt.resolveAttrName(item.NameID)
			val := item.StrVal
			if item.ValType != TypeString {
				val = rt.FormatTypedValue(item.ValType, item.ValData, rt.GlobalPool)
			}
			fmt.Fprintf(&buf, "        <item name=\"%s\">%s</item>\n",
				escapeXMLAttr(attrName), escapeXMLText(val))
		}
		buf.WriteString("    </style>\n")
	}
	buf.WriteString("</resources>\n")
	return os.WriteFile(filepath.Join(valuesDir, "styles.xml"), buf.Bytes(), 0o644)
}

func (rt *ResourceTable) writeArraysXML(valuesDir string, list []ResourceEntry) error {
	if len(list) == 0 {
		return nil
	}
	var buf bytes.Buffer
	buf.WriteString("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<resources>\n")
	for _, e := range list {
		tag := detectArrayTag(e.BagItems)
		fmt.Fprintf(&buf, "    <%s name=\"%s\">\n", tag, escapeXMLAttr(e.Name))
		for _, item := range e.BagItems {
			val := item.StrVal
			if item.ValType != TypeString {
				val = rt.FormatTypedValue(item.ValType, item.ValData, rt.GlobalPool)
			}
			fmt.Fprintf(&buf, "        <item>%s</item>\n", escapeXMLText(val))
		}
		fmt.Fprintf(&buf, "    </%s>\n", tag)
	}
	buf.WriteString("</resources>\n")
	return os.WriteFile(filepath.Join(valuesDir, "arrays.xml"), buf.Bytes(), 0o644)
}

func (rt *ResourceTable) writePluralsXML(valuesDir string, list []ResourceEntry) error {
	if len(list) == 0 {
		return nil
	}
	var buf bytes.Buffer
	buf.WriteString("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<resources>\n")
	for _, e := range list {
		fmt.Fprintf(&buf, "    <plurals name=\"%s\">\n", escapeXMLAttr(e.Name))
		for _, item := range e.BagItems {
			qty, ok := pluralQuantities[item.NameID]
			if !ok {
				qty = "other"
			}
			val := item.StrVal
			if item.ValType != TypeString {
				val = rt.FormatTypedValue(item.ValType, item.ValData, rt.GlobalPool)
			}
			fmt.Fprintf(&buf, "        <item quantity=\"%s\">%s</item>\n", qty, escapeXMLText(val))
		}
		buf.WriteString("    </plurals>\n")
	}
	buf.WriteString("</resources>\n")
	return os.WriteFile(filepath.Join(valuesDir, "plurals.xml"), buf.Bytes(), 0o644)
}

func detectArrayTag(items []BagItem) string {
	if len(items) == 0 {
		return "array"
	}
	allStrings := true
	allInts := true
	for _, it := range items {
		if it.ValType != TypeString {
			allStrings = false
		}
		if it.ValType != TypeIntDec && it.ValType != TypeIntHex {
			allInts = false
		}
	}
	if allStrings {
		return "string-array"
	}
	if allInts {
		return "integer-array"
	}
	return "array"
}

func (rt *ResourceTable) resolveStyleParent(id uint32) string {
	if e, ok := rt.ByID[id]; ok {
		return "@" + e.TypeName + "/" + e.Name
	}
	if id>>24 == 0x01 {
		return fmt.Sprintf("@android:style/0x%08x", id)
	}
	return fmt.Sprintf("@0x%08x", id)
}

func (rt *ResourceTable) resolveAttrName(id uint32) string {
	if e, ok := rt.ByID[id]; ok {
		return e.Name
	}
	if id>>24 == 0x01 {
		return fmt.Sprintf("android:attr_0x%08x", id)
	}
	return fmt.Sprintf("attr_0x%08x", id)
}
