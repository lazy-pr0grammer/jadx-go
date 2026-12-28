package deobf

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"unicode"

	"github.com/skylot/jadx/jadx-go/pkg/clsp"
	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

// Config controls automatic identifier deobfuscation and custom rename mappings.
type Config struct {
	Enabled      bool
	MinLen       int
	MaxLen       int
	MappingsPath string
}

// Renamer maps obfuscated DEX class/field/method identifiers to clean readable Java names.
// Memory is kept strictly bounded by storing only renamed/preserved entries.
type Renamer struct {
	cfg Config

	mu         sync.RWMutex
	pkgMap     map[string]string // dotted pkg -> new pkg
	clsMap     map[string]string // DEX descriptor -> new simple class name
	fieldMap   map[string]string // "clsDesc->fieldName" -> new field name
	methodMap  map[string]string // "clsDesc->mthName" -> new method name
	clsCounter int
	fldCounter int
	mthCounter int
}

// New creates a Renamer and optionally loads ProGuard or JADX (.jobf) rename mappings from cfg.MappingsPath.
func New(cfg Config) (*Renamer, error) {
	if cfg.MinLen <= 0 {
		cfg.MinLen = 3
	}
	if cfg.MaxLen <= 0 {
		cfg.MaxLen = 64
	}
	r := &Renamer{
		cfg:       cfg,
		pkgMap:    make(map[string]string, 16),
		clsMap:    make(map[string]string, 64),
		fieldMap:  make(map[string]string, 64),
		methodMap: make(map[string]string, 64),
	}
	if cfg.MappingsPath != "" {
		if err := r.LoadMappingsFile(cfg.MappingsPath); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// LoadMappingsFile parses both ProGuard (`com.orig.Foo -> a.b.c:`) and JADX `.jobf`
// (`p com.a = pkg1`, `c a.b = Foo`, `f a.b.f:I = count`, `m a.b.c()V = run`) mapping files.
func (r *Renamer) LoadMappingsFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	r.mu.Lock()
	defer r.mu.Unlock()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 16*1024), 4*1024*1024)
	curObfClsDesc := ""
	for sc.Scan() {
		raw := sc.Text()
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		// JADX .jobf rename format:
		//   p com.a = pkg1
		//   c com.pkg.a = CleanName
		//   f com.pkg.a.b:I = count
		//   m com.pkg.a.c()V = run
		if len(trimmed) > 2 && trimmed[1] == ' ' &&
			(trimmed[0] == 'p' || trimmed[0] == 'c' || trimmed[0] == 'f' || trimmed[0] == 'm') {
			if eq := strings.Index(trimmed, "="); eq > 2 {
				left := strings.TrimSpace(trimmed[2:eq])
				right := strings.TrimSpace(trimmed[eq+1:])
				if right == "" {
					continue
				}
				switch trimmed[0] {
				case 'p':
					r.pkgMap[left] = right
				case 'c':
					r.clsMap[dottedToDesc(left)] = right
				case 'f':
					if colon := strings.IndexByte(left, ':'); colon >= 0 {
						left = left[:colon]
					}
					if dot := strings.LastIndexByte(left, '.'); dot >= 0 {
						r.fieldMap[dottedToDesc(left[:dot])+"->"+left[dot+1:]] = right
					}
				case 'm':
					if lpar := strings.IndexByte(left, '('); lpar >= 0 {
						left = left[:lpar]
					}
					if dot := strings.LastIndexByte(left, '.'); dot >= 0 {
						r.methodMap[dottedToDesc(left[:dot])+"->"+left[dot+1:]] = right
					}
				}
			}
			continue
		}

		// ProGuard format:
		//   com.example.RealName -> a.b:
		//       int realField -> f
		//       1:10:void realMethod(int) -> m
		if !strings.HasPrefix(raw, " ") && !strings.HasPrefix(raw, "\t") {
			if arrow := strings.Index(trimmed, "->"); arrow > 0 {
				orig := strings.TrimSpace(trimmed[:arrow])
				obf := strings.TrimSuffix(strings.TrimSpace(trimmed[arrow+2:]), ":")
				obfDesc := dottedToDesc(obf)
				curObfClsDesc = obfDesc
				r.clsMap[obfDesc] = simpleName(orig)
			}
			continue
		}

		if curObfClsDesc != "" {
			if arrow := strings.Index(trimmed, "->"); arrow > 0 {
				left := strings.TrimSpace(trimmed[:arrow])
				obfMember := strings.TrimSpace(trimmed[arrow+2:])
				if lpar := strings.IndexByte(left, '('); lpar > 0 {
					// Method mapping
					beforePar := strings.TrimSpace(left[:lpar])
					parts := strings.Fields(beforePar)
					if len(parts) > 0 {
						origMth := parts[len(parts)-1]
						r.methodMap[curObfClsDesc+"->"+obfMember] = origMth
					}
				} else {
					// Field mapping
					parts := strings.Fields(left)
					if len(parts) > 0 {
						origFld := parts[len(parts)-1]
						r.fieldMap[curObfClsDesc+"->"+obfMember] = origFld
					}
				}
			}
		}
	}
	return sc.Err()
}

// SaveJOBF writes all active class, field, and method renames in deterministic sorted JADX `.jobf` format.
func (r *Renamer) SaveJOBF(path string) error {
	if r == nil || path == "" {
		return nil
	}
	r.mu.RLock()
	var lines []string
	for orig, renamed := range r.pkgMap {
		if orig != "" && renamed != "" && orig != renamed {
			lines = append(lines, fmt.Sprintf("p %s = %s", orig, renamed))
		}
	}
	for desc, renamed := range r.clsMap {
		dotted := descToDotted(desc)
		if dotted != "" && renamed != "" && simpleName(dotted) != renamed {
			lines = append(lines, fmt.Sprintf("c %s = %s", dotted, renamed))
		}
	}
	for key, renamed := range r.fieldMap {
		if sep := strings.Index(key, "->"); sep > 0 {
			dotted := descToDotted(key[:sep])
			orig := key[sep+2:]
			if orig != renamed && renamed != "" {
				lines = append(lines, fmt.Sprintf("f %s.%s = %s", dotted, orig, renamed))
			}
		}
	}
	for key, renamed := range r.methodMap {
		if sep := strings.Index(key, "->"); sep > 0 {
			dotted := descToDotted(key[:sep])
			orig := key[sep+2:]
			if orig != renamed && renamed != "" {
				lines = append(lines, fmt.Sprintf("m %s.%s = %s", dotted, orig, renamed))
			}
		}
	}
	r.mu.RUnlock()

	sort.Strings(lines)
	var buf bytes.Buffer
	for _, ln := range lines {
		buf.WriteString(ln)
		buf.WriteByte('\n')
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

// PrepareDex deterministically pre-assigns class, field, and hierarchy-aware method renames
// in DEX class order (0..ClassDefsSize-1) on a single goroutine before concurrent workers run.
// Methods overriding SDK/framework methods are preserved untouched, and methods overriding
// obfuscated app superclass/interface methods inherit the exact same renamed identifier.
func (r *Renamer) PrepareDex(df *dex.File, clspGraph *clsp.Graph) {
	if r == nil || !r.cfg.Enabled || df == nil {
		return
	}
	nClasses := df.Header.ClassDefsSize
	if nClasses == 0 {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	// Pass 1: Assign class names in deterministic DEX order.
	for i := uint32(0); i < nClasses; i++ {
		cd := df.ClassDefAt(i)
		clsDesc := df.TypeDescriptor(cd.ClassIdx)
		if clsDesc == "" || isFrameworkClass(clsDesc) {
			continue
		}
		simp := simpleName(dex.DescriptorToJava(clsDesc))
		if _, exists := r.clsMap[clsDesc]; !exists && r.shouldRename(simp) {
			r.clsCounter++
			r.clsMap[clsDesc] = fmt.Sprintf("C%04d%s", r.clsCounter, cleanSuffix(simp))
		}
	}

	// Pass 2: Assign field and hierarchy-aware method names in deterministic DEX order.
	for i := uint32(0); i < nClasses; i++ {
		cd := df.ClassDefAt(i)
		if cd.ClassDataOff == 0 {
			continue
		}
		clsDesc := df.TypeDescriptor(cd.ClassIdx)
		if clsDesc == "" || isFrameworkClass(clsDesc) {
			continue
		}
		cdata := df.ParseClassData(cd)
		for _, ef := range cdata.StaticFields {
			fld := df.Field(ef.FieldIdx)
			r.assignFieldLocked(clsDesc, fld.Name)
		}
		for _, ef := range cdata.InstanceFields {
			fld := df.Field(ef.FieldIdx)
			r.assignFieldLocked(clsDesc, fld.Name)
		}
		for _, em := range cdata.DirectMethods {
			mName, _, _ := df.MethodQuickMeta(em.MethodIdx)
			if isProtectedMethodName(mName) {
				continue
			}
			r.assignMethodLocked(clsDesc, mName)
		}
		for _, em := range cdata.VirtualMethods {
			mName, _, paramCount := df.MethodQuickMeta(em.MethodIdx)
			if isProtectedMethodName(mName) {
				continue
			}
			key := clsDesc + "->" + mName
			if _, exists := r.methodMap[key]; exists {
				continue
			}
			if !r.shouldRename(mName) {
				continue
			}
			if clspGraph != nil {
				ownerDesc, isSDK, found := clspGraph.FindAncestorMethodOwner(clsDesc, mName, int(paramCount))
				if found {
					if isSDK || isFrameworkClass(ownerDesc) {
						// Preserve SDK/framework override intact (e.g. Runnable.run, Object.equals)
						r.methodMap[key] = mName
						continue
					}
					if ownerDesc != "" {
						// Unify override name with topmost app superclass/interface method
						ownerRenamed := r.assignMethodLocked(ownerDesc, mName)
						r.methodMap[key] = ownerRenamed
						continue
					}
				}
			}
			r.assignMethodLocked(clsDesc, mName)
		}
	}
}

func (r *Renamer) assignFieldLocked(clsDesc, name string) string {
	if name == "" || isFrameworkClass(clsDesc) || !r.shouldRename(name) {
		return name
	}
	key := clsDesc + "->" + name
	if nm, ok := r.fieldMap[key]; ok {
		return nm
	}
	r.fldCounter++
	nm := fmt.Sprintf("f%d%s", r.fldCounter, cleanSuffix(name))
	r.fieldMap[key] = nm
	return nm
}

func (r *Renamer) assignMethodLocked(clsDesc, name string) string {
	if name == "" || isProtectedMethodName(name) || isFrameworkClass(clsDesc) || !r.shouldRename(name) {
		return name
	}
	key := clsDesc + "->" + name
	if nm, ok := r.methodMap[key]; ok {
		return nm
	}
	r.mthCounter++
	nm := fmt.Sprintf("m%d%s", r.mthCounter, cleanSuffix(name))
	r.methodMap[key] = nm
	return nm
}

// RenameClass returns the deobfuscated simple class name for clsDesc.
func (r *Renamer) RenameClass(clsDesc, currentSimple string) string {
	if r == nil {
		return currentSimple
	}
	r.mu.RLock()
	if nm, ok := r.clsMap[clsDesc]; ok {
		r.mu.RUnlock()
		return nm
	}
	r.mu.RUnlock()

	if !r.cfg.Enabled || isFrameworkClass(clsDesc) || !r.shouldRename(currentSimple) {
		return currentSimple
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if nm, ok := r.clsMap[clsDesc]; ok {
		return nm
	}
	r.clsCounter++
	nm := fmt.Sprintf("C%04d%s", r.clsCounter, cleanSuffix(currentSimple))
	r.clsMap[clsDesc] = nm
	return nm
}

// RenameField returns the deobfuscated field name.
func (r *Renamer) RenameField(clsDesc, name string) string {
	if r == nil {
		return name
	}
	key := clsDesc + "->" + name
	r.mu.RLock()
	if nm, ok := r.fieldMap[key]; ok {
		r.mu.RUnlock()
		return nm
	}
	r.mu.RUnlock()

	if !r.cfg.Enabled || isFrameworkClass(clsDesc) || !r.shouldRename(name) {
		return name
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.assignFieldLocked(clsDesc, name)
}

// RenameMethod returns the deobfuscated method name (skipping constructors & protected/standard names).
func (r *Renamer) RenameMethod(clsDesc, name string) string {
	if r == nil || isProtectedMethodName(name) {
		return name
	}
	key := clsDesc + "->" + name
	r.mu.RLock()
	if nm, ok := r.methodMap[key]; ok {
		r.mu.RUnlock()
		return nm
	}
	r.mu.RUnlock()

	if !r.cfg.Enabled || isFrameworkClass(clsDesc) || !r.shouldRename(name) {
		return name
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.assignMethodLocked(clsDesc, name)
}

func isProtectedMethodName(name string) bool {
	switch name {
	case "", "<init>", "<clinit>", "main", "values", "valueOf",
		"readObject", "writeObject", "readResolve", "writeReplace":
		return true
	}
	return false
}

func (r *Renamer) shouldRename(name string) bool {
	if len(name) < r.cfg.MinLen || len(name) > r.cfg.MaxLen {
		return true
	}
	for _, ch := range name {
		if ch > 0x7e || (!unicode.IsLetter(ch) && !unicode.IsDigit(ch) && ch != '_' && ch != '$') {
			return true
		}
	}
	return false
}

func isFrameworkClass(desc string) bool {
	return strings.HasPrefix(desc, "Ljava/") ||
		strings.HasPrefix(desc, "Ljavax/") ||
		strings.HasPrefix(desc, "Landroid/") ||
		strings.HasPrefix(desc, "Landroidx/") ||
		strings.HasPrefix(desc, "Lkotlin/")
}

func dottedToDesc(s string) string {
	if strings.HasPrefix(s, "L") && strings.HasSuffix(s, ";") {
		return s
	}
	return "L" + strings.ReplaceAll(s, ".", "/") + ";"
}

func descToDotted(desc string) string {
	if len(desc) >= 2 && desc[0] == 'L' && desc[len(desc)-1] == ';' {
		return strings.ReplaceAll(desc[1:len(desc)-1], "/", ".")
	}
	return desc
}

func simpleName(full string) string {
	if idx := strings.LastIndexByte(full, '.'); idx >= 0 {
		return full[idx+1:]
	}
	return full
}

func cleanSuffix(s string) string {
	var sb strings.Builder
	for _, ch := range s {
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') {
			sb.WriteRune(ch)
			if sb.Len() >= 8 {
				break
			}
		}
	}
	return sb.String()
}
