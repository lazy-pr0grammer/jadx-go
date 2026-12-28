package axml

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
)

// DecodeBinaryXML decodes an Android binary XML file (e.g. AndroidManifest.xml or res/layout/*.xml)
// into human-readable UTF-8 XML, resolving resource references via rt when provided.
func DecodeBinaryXML(data []byte, rt *ResourceTable) ([]byte, error) {
	if len(data) < 8 {
		return nil, fmt.Errorf("binary XML too short (%d bytes)", len(data))
	}
	le := binary.LittleEndian
	chunkType := le.Uint16(data[0:2])
	headerSize := int(le.Uint16(data[2:4]))
	if chunkType != ResXMLType {
		return nil, fmt.Errorf("expected RES_XML_TYPE (0x0003), got 0x%04x", chunkType)
	}
	if headerSize < 8 || headerSize > len(data) {
		return nil, fmt.Errorf("invalid binary XML header size %d", headerSize)
	}

	var sp *StringPool
	var resIDs []uint32
	nsPrefix := make(map[string]string) // uri -> prefix
	var pendingNS []struct{ prefix, uri string }

	var out bytes.Buffer
	out.WriteString("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n")

	indent := 0
	writeIndent := func(n int) {
		if n > 64 {
			n = 64
		}
		for i := 0; i < n; i++ {
			out.WriteString("    ")
		}
	}

	pos := headerSize
	for pos+8 <= len(data) {
		cType := le.Uint16(data[pos : pos+2])
		cHeaderSize := int(le.Uint16(data[pos+2 : pos+4]))
		cSizeU32 := le.Uint32(data[pos+4 : pos+8])
		if cSizeU32 < 8 || uint64(pos)+uint64(cSizeU32) > uint64(len(data)) {
			break
		}
		cSize := int(cSizeU32)
		if cHeaderSize < 8 || cHeaderSize > cSize {
			pos += cSize
			continue
		}
		chunk := data[pos : pos+cSize]

		switch cType {
		case ResStringPoolType:
			var err error
			sp, err = ParseStringPool(chunk)
			if err != nil {
				return nil, err
			}

		case ResXMLResourceMapType:
			if cSize > cHeaderSize {
				cnt := (cSize - cHeaderSize) / 4
				resIDs = make([]uint32, cnt)
				for i := 0; i < cnt; i++ {
					resIDs[i] = le.Uint32(chunk[cHeaderSize+i*4 : cHeaderSize+i*4+4])
				}
			}

		case ResXMLStartNamespaceType:
			if cHeaderSize+8 <= len(chunk) && sp != nil {
				pIdx := le.Uint32(chunk[cHeaderSize : cHeaderSize+4])
				uIdx := le.Uint32(chunk[cHeaderSize+4 : cHeaderSize+8])
				prefix := sp.Get(pIdx)
				uri := sp.Get(uIdx)
				if uri != "" {
					nsPrefix[uri] = prefix
					pendingNS = append(pendingNS, struct{ prefix, uri string }{prefix, uri})
				}
			}

		case ResXMLEndNamespaceType:
			// Namespace closing tracked implicitly by XML structure

		case ResXMLStartElementType:
			if cHeaderSize+20 <= len(chunk) && sp != nil {
				ext := chunk[cHeaderSize:]
				nsIdx := le.Uint32(ext[0:4])
				nameIdx := le.Uint32(ext[4:8])
				attrStart := int(le.Uint16(ext[8:10]))
				attrSize := int(le.Uint16(ext[10:12]))
				attrCount := int(le.Uint16(ext[12:14]))

				tagName := sp.Get(nameIdx)
				if nsIdx != noEntry32 {
					if uri := sp.Get(nsIdx); uri != "" {
						if p := nsPrefix[uri]; p != "" {
							tagName = p + ":" + tagName
						}
					}
				}

				writeIndent(indent)
				out.WriteByte('<')
				out.WriteString(tagName)

				// Emit pending xmlns declarations on this element
				for _, ns := range pendingNS {
					if ns.prefix != "" {
						fmt.Fprintf(&out, " xmlns:%s=\"%s\"", ns.prefix, escapeXMLAttr(ns.uri))
					} else {
						fmt.Fprintf(&out, " xmlns=\"%s\"", escapeXMLAttr(ns.uri))
					}
				}
				pendingNS = pendingNS[:0]

				// Emit attributes
				if attrSize >= 20 && attrStart >= 0 && attrStart < len(ext) {
					maxAttrs := (len(ext) - attrStart) / attrSize
					if attrCount > maxAttrs {
						attrCount = maxAttrs
					}
					for i := 0; i < attrCount; i++ {
						aOff := attrStart + i*attrSize
						if aOff < 0 || aOff+20 > len(ext) {
							break
						}
						aNsIdx := le.Uint32(ext[aOff : aOff+4])
						aNameIdx := le.Uint32(ext[aOff+4 : aOff+8])
						aRawValIdx := le.Uint32(ext[aOff+8 : aOff+12])
						valType := ext[aOff+15]
						valData := le.Uint32(ext[aOff+16 : aOff+20])

						attrName := sp.Get(aNameIdx)
						if attrName == "" && int(aNameIdx) < len(resIDs) {
							attrName = fmt.Sprintf("attr_0x%08x", resIDs[aNameIdx])
						}
						if aNsIdx != noEntry32 {
							if uri := sp.Get(aNsIdx); uri != "" {
								if p := nsPrefix[uri]; p != "" {
									attrName = p + ":" + attrName
								} else if strings.Contains(uri, "android") {
									attrName = "android:" + attrName
								}
							}
						}

						var valStr string
						if aRawValIdx != noEntry32 && valType == TypeString {
							valStr = sp.Get(aRawValIdx)
						} else {
							valStr = rt.FormatTypedValue(valType, valData, sp)
						}

						fmt.Fprintf(&out, " %s=\"%s\"", attrName, escapeXMLAttr(valStr))
					}
				}

				out.WriteString(">\n")
				if indent < 512 {
					indent++
				}
			}

		case ResXMLEndElementType:
			if cHeaderSize+8 <= len(chunk) && sp != nil {
				if indent > 0 {
					indent--
				}
				ext := chunk[cHeaderSize:]
				nsIdx := le.Uint32(ext[0:4])
				nameIdx := le.Uint32(ext[4:8])
				tagName := sp.Get(nameIdx)
				if nsIdx != noEntry32 {
					if uri := sp.Get(nsIdx); uri != "" {
						if p := nsPrefix[uri]; p != "" {
							tagName = p + ":" + tagName
						}
					}
				}
				writeIndent(indent)
				out.WriteString("</")
				out.WriteString(tagName)
				out.WriteString(">\n")
			}

		case ResXMLCDATAType:
			if cHeaderSize+4 <= len(chunk) && sp != nil {
				dataIdx := le.Uint32(chunk[cHeaderSize : cHeaderSize+4])
				if txt := sp.Get(dataIdx); txt != "" {
					writeIndent(indent)
					out.WriteString(escapeXMLText(txt))
					out.WriteByte('\n')
				}
			}
		}

		pos += cSize
	}

	return out.Bytes(), nil
}
