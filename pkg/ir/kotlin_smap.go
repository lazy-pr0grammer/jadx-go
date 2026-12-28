package ir

import (
	"strconv"
	"strings"

	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

// SMAP holds parsed JSR-045 Kotlin SourceMap data from @SourceDebugExtension.
type SMAP struct {
	Files []SMAPFile
}

// SMAPFile maps one source file entry inside a Kotlin SMAP stratum.
type SMAPFile struct {
	Index    int
	FileName string
	Path     string
	Ranges   []SMAPRange
}

// SMAPRange maps original Kotlin line range to bytecode destination line range.
type SMAPRange struct {
	SourceLine int
	DestLine   int
	Range      int
}

// ExtractSourceDebugExtension reads Kotlin's @SourceDebugExtension SMAP string from class annotations.
func ExtractSourceDebugExtension(anns []dex.Annotation) string {
	for _, a := range anns {
		if a.TypeDesc == "Lkotlin/jvm/internal/SourceDebugExtension;" ||
			a.TypeDesc == "Ldalvik/annotation/SourceDebugExtension;" {
			for _, el := range a.Elements {
				if el.Name == "value" {
					if el.Value.Type == dex.ValueString {
						return el.Value.StrVal
					}
					if el.Value.Type == dex.ValueArray {
						var sb strings.Builder
						for _, it := range el.Value.ArrayVal {
							sb.WriteString(it.StrVal)
						}
						return sb.String()
					}
				}
			}
		}
	}
	return ""
}

// ParseSMAP parses JSR-045 Kotlin SMAP debug info (ported from jadx-kotlin-source-debug-extension).
func ParseSMAP(mapping string) *SMAP {
	if mapping == "" {
		return nil
	}
	rawLines := strings.FieldsFunc(mapping, func(r rune) bool { return r == '\n' || r == '\r' })
	idx := 0
	for idx < len(rawLines) && rawLines[idx] != "*S Kotlin" {
		idx++
	}
	if idx >= len(rawLines) {
		return nil
	}
	idx++
	if idx >= len(rawLines) || rawLines[idx] != "*F" {
		return nil
	}
	idx++

	fileMap := make(map[int]int) // SMAP file index -> slice index
	var files []SMAPFile

	// Parse *F section
	for idx < len(rawLines) {
		line := rawLines[idx]
		idx++
		if line == "*L" {
			break
		}
		if line == "*F" || line == "*E" || strings.HasPrefix(line, "*S ") {
			return nil
		}
		hasPath := strings.HasPrefix(line, "+ ")
		rest := line
		if hasPath {
			rest = line[2:]
		}
		sp := strings.IndexByte(rest, ' ')
		if sp <= 0 {
			continue
		}
		fIdx, err := strconv.Atoi(rest[:sp])
		if err != nil {
			continue
		}
		fileName := strings.TrimSpace(rest[sp+1:])
		path := fileName
		if hasPath && idx < len(rawLines) {
			path = strings.TrimSpace(rawLines[idx])
			idx++
		}
		fileMap[fIdx] = len(files)
		files = append(files, SMAPFile{
			Index:    fIdx,
			FileName: fileName,
			Path:     path,
		})
	}

	// Parse *L section: <source>#<file>[,<sourceRange>]:<dest>[,<destMultiplier>]
	for idx < len(rawLines) {
		line := rawLines[idx]
		idx++
		if line == "*E" || strings.HasPrefix(line, "*S ") {
			break
		}
		if line == "*L" || line == "*F" {
			return nil
		}
		hashPos := strings.IndexByte(line, '#')
		if hashPos < 0 {
			continue
		}
		colonPos := strings.IndexByte(line[hashPos:], ':')
		if colonPos < 0 {
			continue
		}
		colonPos += hashPos

		srcRangeSep := colonPos
		if c := strings.IndexByte(line[hashPos:colonPos], ','); c >= 0 {
			srcRangeSep = hashPos + c
		}
		destMultSep := len(line)
		if c := strings.IndexByte(line[colonPos+1:], ','); c >= 0 {
			destMultSep = colonPos + 1 + c
		}

		srcLine, err1 := strconv.Atoi(line[:hashPos])
		fileIdx, err2 := strconv.Atoi(line[hashPos+1 : srcRangeSep])
		destLine, err3 := strconv.Atoi(line[colonPos+1 : destMultSep])
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		rng := 1
		if destMultSep != len(line) {
			if v, e := strconv.Atoi(line[destMultSep+1:]); e == nil && v > 0 {
				rng = v
			}
		} else if srcRangeSep != colonPos {
			if v, e := strconv.Atoi(line[srcRangeSep+1 : colonPos]); e == nil && v > 0 {
				rng = v
			}
		}
		if si, ok := fileMap[fileIdx]; ok {
			files[si].Ranges = append(files[si].Ranges, SMAPRange{
				SourceLine: srcLine,
				DestLine:   destLine,
				Range:      rng,
			})
		}
	}
	if len(files) == 0 {
		return nil
	}
	return &SMAP{Files: files}
}

// PrimarySourceAlias returns the original Kotlin source file alias (e.g. "UserRepository.kt")
// and stripped simple class alias (e.g. "UserRepository") from SMAP metadata.
func (s *SMAP) PrimarySourceAlias() (filePath string, classAlias string) {
	if s == nil || len(s.Files) == 0 {
		return "", ""
	}
	f := s.Files[0]
	filePath = f.Path
	if filePath == "" {
		filePath = f.FileName
	}
	base := f.FileName
	if slash := strings.LastIndexByte(base, '/'); slash >= 0 {
		base = base[slash+1:]
	}
	base = strings.TrimSuffix(base, ".kt")
	if isValidJavaIdent(base) {
		classAlias = base
	}
	return filePath, classAlias
}
