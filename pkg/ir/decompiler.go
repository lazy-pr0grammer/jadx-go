package ir

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/skylot/jadx/jadx-go/pkg/clsp"
	"github.com/skylot/jadx/jadx-go/pkg/deobf"
	"github.com/skylot/jadx/jadx-go/pkg/dex"
	"github.com/skylot/jadx/jadx-go/pkg/security"
)

// Options configures the streaming Go decompiler.
type Options struct {
	OutDir         string
	Threads        int
	ResLookup      func(uint32) (string, bool)
	Clsp           *clsp.Graph
	Renamer         *deobf.Renamer
	DisableDecrypt  bool // disable dynamic string decryption (enabled by default)
	CaseSensitiveFS bool // when false (default), suffix case-colliding class filenames (e.g. a.java vs A_c2.java)
	// OnClass is an optional callback instead of writing files to OutDir (useful for tests/benchmarks).
	// When Threads > 1, OnClass may be invoked concurrently by multiple workers.
	OnClass func(classDesc string, source []byte) error
}

// Stats reports decompilation throughput and counts.
type Stats struct {
	DexFiles int64
	Classes  int64
	Methods  int64
	Errors   int64
	BytesOut int64
}

// workerBuf holds reusable per-worker buffers to keep heap allocations minimal.
type workerBuf struct {
	insns []dex.DecodedInsn
	out   bytes.Buffer
	cg    ClassCodegen
}

var workerPool = sync.Pool{
	New: func() any {
		return &workerBuf{
			insns: make([]dex.DecodedInsn, 0, 256),
		}
	},
}

// DecompileBundle streams every DEX file in bundle, decompiling classes concurrently
// with bounded worker buffers and zero persistent AST retention, keeping RSS strictly flat.
func DecompileBundle(bundle *dex.InputBundle, opts Options) (Stats, error) {
	var stats Stats
	threads := opts.Threads
	if threads <= 0 {
		threads = runtime.GOMAXPROCS(0)
		if threads > 8 {
			// Cap default parallelism at 8 workers to keep concurrent live arenas comfortably within the 50 MiB RSS budget.
			threads = 8
		}
	}

	err := bundle.ForEachDex(func(_ int, df *dex.File) error {
		atomic.AddInt64(&stats.DexFiles, 1)
		nClasses := df.Header.ClassDefsSize
		if nClasses == 0 {
			return nil
		}

		// Build compact inner-class nesting map (`Outer$Inner` -> nested inside `Outer.java`)
		innerIdx := BuildInnerIndex(df)

		// Build lightweight static String decryptor index (zero-alloc ULEB128 scan)
		var decryptIdx *DecryptorIndex
		if !opts.DisableDecrypt {
			decryptIdx = BuildDecryptorIndex(df)
		}
		enumSwitchIdx := BuildEnumSwitchIndex(df)

		// Register non-trivial app class hierarchy & overridable parent/interface methods into Clsp graph.
		// Classes directly extending java.lang.Object with no interfaces and no subclasses are skipped
		// (zero memory overhead on flat classes!).
		if opts.Clsp != nil {
			RegisterDexHierarchy(df, opts.Clsp)
		}

		// Deterministically pre-assign --deobf names in DEX order with hierarchy-aware @Override safety
		// before concurrent workers run.
		if opts.Renamer != nil {
			opts.Renamer.PrepareDex(df, opts.Clsp)
		}

		// Detect case-insensitive output path collisions before spawning workers so e.g. a.java
		// and A.java do not overwrite each other on Windows/macOS. Uses a compact FNV-64a hash table
		// freed immediately after scanning so zero memory is retained during codegen.
		var caseCollisions map[uint32]int
		if !opts.CaseSensitiveFS && opts.OutDir != "" && opts.OnClass == nil {
			caseCollisions = detectCaseCollisions(df, innerIdx, opts.Renamer)
		}

		// Distribute class indices via an atomic counter (zero channel allocation overhead!)
		var nextIdx uint32
		var wg sync.WaitGroup
		var firstErr error
		var errMu sync.Mutex

		setErr := func(e error) {
			errMu.Lock()
			if firstErr == nil {
				firstErr = e
			}
			errMu.Unlock()
		}

		workers := threads
		if int(nClasses) < workers {
			workers = int(nClasses)
		}

		wg.Add(workers)
		for w := 0; w < workers; w++ {
			go func() {
				defer wg.Done()
				wb := workerPool.Get().(*workerBuf)
				defer func() {
					// Shrink oversized buffers before returning to pool so spikes don't linger!
					if cap(wb.insns) > 8192 {
						wb.insns = make([]dex.DecodedInsn, 0, 256)
					}
					if wb.out.Cap() > 256*1024 {
						wb.out = bytes.Buffer{}
					}
					if wb.cg.bodyBuf.Cap() > 256*1024 {
						wb.cg.bodyBuf = bytes.Buffer{}
					}
					if wb.cg.methodBuf.Cap() > 256*1024 {
						wb.cg.methodBuf = bytes.Buffer{}
					}
					wb.cg.Dex = nil
					wb.cg.ResLookup = nil
					wb.cg.Clsp = nil
					wb.cg.Renamer = nil
					wb.cg.Decryptors = nil
					wb.cg.EnumSwitches = nil
					workerPool.Put(wb)
				}()

				wb.cg.Dex = df
				wb.cg.ResLookup = opts.ResLookup
				wb.cg.Clsp = opts.Clsp
				wb.cg.Renamer = opts.Renamer
				wb.cg.Decryptors = decryptIdx
				wb.cg.EnumSwitches = enumSwitchIdx

				for {
					idx := atomic.AddUint32(&nextIdx, 1) - 1
					if idx >= nClasses {
						return
					}
					// Skip inner classes as top-level files; they are emitted nested inside their outer class!
					if int(idx) < len(innerIdx.IsInner) && innerIdx.IsInner[idx] {
						continue
					}
					cd := df.ClassDefAt(idx)
					clsDesc := df.TypeDescriptor(cd.ClassIdx)
					if clsDesc == "" {
						continue
					}

					wb.out.Reset()
					wb.insns = wb.cg.EmitClassWithInners(cd, innerIdx, wb.insns, &wb.out)
					atomic.AddInt64(&stats.Classes, 1)
					if children := innerIdx.Children[idx]; len(children) > 0 {
						atomic.AddInt64(&stats.Classes, int64(len(children)))
					}
					atomic.AddInt64(&stats.BytesOut, int64(wb.out.Len()))

					if opts.OnClass != nil {
						if err := opts.OnClass(clsDesc, wb.out.Bytes()); err != nil {
							atomic.AddInt64(&stats.Errors, 1)
							setErr(err)
							return
						}
					} else if opts.OutDir != "" {
						relPath := resolveClassRelPath(clsDesc, opts.Renamer)
						if suffix := caseCollisions[idx]; suffix > 1 && strings.HasSuffix(relPath, ".java") {
							relPath = fmt.Sprintf("%s_c%d.java", strings.TrimSuffix(relPath, ".java"), suffix)
						}
						relPath = security.SanitizeRelPath(relPath)
						fullPath, jerr := security.SafeJoin(opts.OutDir, relPath)
						if jerr != nil {
							atomic.AddInt64(&stats.Errors, 1)
							setErr(jerr)
							return
						}
						if err := writeFileEnsuringDir(fullPath, wb.out.Bytes()); err != nil {
							atomic.AddInt64(&stats.Errors, 1)
							setErr(err)
							return
						}
					}
				}
			}()
		}
		wg.Wait()
		// Release string cache between DEX files
		df.ResetCache()
		return firstErr
	})
	return stats, err
}

// RegisterDexHierarchy registers non-trivial app class inheritance edges and overridable
// methods of app superclasses/interfaces into g. On flat Object-only classes with no subclasses,
// it performs zero ClassData parses and zero allocations.
func RegisterDexHierarchy(df *dex.File, g *clsp.Graph) {
	if df == nil || g == nil {
		return
	}
	nClasses := df.Header.ClassDefsSize
	var parentTypes map[uint32]struct{}
	hasInterface := false

	for i := uint32(0); i < nClasses; i++ {
		cd := df.ClassDefAt(i)
		if (cd.AccessFlags & dex.AccInterface) != 0 {
			hasInterface = true
		}
		sup := ""
		if cd.SuperclassIdx != dex.NoIndex {
			sup = df.TypeDescriptor(cd.SuperclassIdx)
		}
		if (sup == "" || sup == "Ljava/lang/Object;") && cd.InterfacesOff == 0 {
			continue
		}
		desc := df.TypeDescriptor(cd.ClassIdx)
		ifaces := df.ClassInterfaces(cd)
		g.AddAppClass(desc, sup, ifaces)

		if parentTypes == nil {
			parentTypes = make(map[uint32]struct{}, 32)
		}
		if sup != "" && sup != "Ljava/lang/Object;" {
			parentTypes[cd.SuperclassIdx] = struct{}{}
		}
		if cd.InterfacesOff != 0 {
			for _, ifIdx := range df.ClassInterfaceTypeIdxs(cd) {
				parentTypes[ifIdx] = struct{}{}
			}
		}
	}

	if len(parentTypes) == 0 && !hasInterface {
		return
	}

	// Register overridable methods only for classes that are interfaces or referenced as parents.
	for i := uint32(0); i < nClasses; i++ {
		cd := df.ClassDefAt(i)
		isIface := (cd.AccessFlags & dex.AccInterface) != 0
		if !isIface {
			if _, ok := parentTypes[cd.ClassIdx]; !ok {
				continue
			}
		}
		if cd.ClassDataOff == 0 {
			continue
		}
		desc := df.TypeDescriptor(cd.ClassIdx)
		cdata := df.ParseClassData(cd)
		for _, em := range cdata.VirtualMethods {
			if (em.AccessFlags & (dex.AccPrivate | dex.AccStatic | dex.AccFinal)) != 0 {
				continue
			}
			mName, _, paramCount := df.MethodQuickMeta(em.MethodIdx)
			if mName != "" && mName != "<init>" && mName != "<clinit>" {
				g.AddAppMethod(desc, mName, int(paramCount))
			}
		}
	}
}

func resolveClassRelPath(clsDesc string, renamer *deobf.Renamer) string {
	outDesc := clsDesc
	if renamer != nil {
		fullJava := dex.DescriptorToJava(clsDesc)
		if dot := strings.LastIndexByte(fullJava, '.'); dot >= 0 {
			renamed := renamer.RenameClass(clsDesc, fullJava[dot+1:])
			outDesc = "L" + strings.ReplaceAll(fullJava[:dot], ".", "/") + "/" + renamed + ";"
		} else {
			renamed := renamer.RenameClass(clsDesc, fullJava)
			outDesc = "L" + renamed + ";"
		}
	}
	return ClassDescToFilePath(outDesc)
}

func fnv64aLower(s string) uint64 {
	var h uint64 = 14695981039346656037
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		h ^= uint64(c)
		h *= 1099511628211
	}
	return h
}

func detectCaseCollisions(df *dex.File, innerIdx InnerIndex, renamer *deobf.Renamer) map[uint32]int {
	nClasses := df.Header.ClassDefsSize
	seen := make(map[uint64]int, nClasses)
	var collisions map[uint32]int
	for idx := uint32(0); idx < nClasses; idx++ {
		if int(idx) < len(innerIdx.IsInner) && innerIdx.IsInner[idx] {
			continue
		}
		cd := df.ClassDefAt(idx)
		clsDesc := df.TypeDescriptor(cd.ClassIdx)
		if clsDesc == "" {
			continue
		}
		rel := resolveClassRelPath(clsDesc, renamer)
		key := fnv64aLower(rel)
		cnt := seen[key] + 1
		seen[key] = cnt
		if cnt > 1 {
			if collisions == nil {
				collisions = make(map[uint32]int, 8)
			}
			collisions[idx] = cnt
		}
	}
	return collisions
}

// ClassDescToFilePath converts "Lcom/example/Foo;" to "com/example/Foo.java".
func ClassDescToFilePath(desc string) string {
	s := desc
	if len(s) >= 2 && s[0] == 'L' && s[len(s)-1] == ';' {
		s = s[1 : len(s)-1]
	}
	// Sanitize path traversal characters defensively
	s = strings.ReplaceAll(s, "..", "_")
	parts := strings.Split(s, "/")
	for i, p := range parts {
		if p == "" {
			parts[i] = "_"
		}
	}
	return filepath.Join(parts...) + ".java"
}

var dirCache sync.Map // avoids redundant os.MkdirAll syscalls for hot packages

func writeFileEnsuringDir(path string, data []byte) error {
	dir := filepath.Dir(path)
	if _, ok := dirCache.Load(dir); !ok {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("mkdir %s: %w", dir, err)
		}
		dirCache.Store(dir, struct{}{})
	}
	return os.WriteFile(path, data, 0o644)
}
