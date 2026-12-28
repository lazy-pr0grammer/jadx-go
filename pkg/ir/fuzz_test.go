package ir

import "testing"

func FuzzKotlinMetadata(f *testing.F) {
	// Seed both raw '\x00'-prefixed mode and 7-bit packed BitEncoding mode
	f.Add(1, "\x00\x02\x08\x01\x08\x01", "foo\x00bar")
	f.Add(1, "\x01\x02\x03\x04\x05\x06\x07\x08", "a\x00b")
	f.Add(2, "\x00\x00", "")
	f.Add(5, "", "")

	f.Fuzz(func(t *testing.T, kind int, d1Raw string, d2Joined string) {
		d1 := []string{d1Raw}
		var d2 []string
		if d2Joined != "" {
			start := 0
			for i := 0; i < len(d2Joined); i++ {
				if d2Joined[i] == 0 {
					d2 = append(d2, d2Joined[start:i])
					start = i + 1
				}
			}
			d2 = append(d2, d2Joined[start:])
		}
		meta := &KotlinClassMeta{Kind: kind}
		decodeKotlinMetadataProto(d1, d2, meta)
	})
}
