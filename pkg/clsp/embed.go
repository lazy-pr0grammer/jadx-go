package clsp

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"fmt"
)

//go:embed core.jcst.gz
var embeddedCoreJCSTGZ []byte

// LoadEmbedded streams the embedded Android SDK core.jcst.gz archive directly into a compact Graph
// without materializing the uncompressed archive in Go heap.
func LoadEmbedded() (*Graph, error) {
	gzr, err := gzip.NewReader(bytes.NewReader(embeddedCoreJCSTGZ))
	if err != nil {
		return nil, fmt.Errorf("open embedded core.jcst.gz: %w", err)
	}
	defer gzr.Close()
	return Load(gzr)
}
