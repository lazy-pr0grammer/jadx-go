package mcp

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"sort"
	"strings"

	"github.com/skylot/jadx/jadx-go/pkg/dex"
	"github.com/skylot/jadx/jadx-go/pkg/ir"
)

type hotspot struct {
	Class     string   `json:"class"`
	Score     int      `json:"score"`
	Signals   []string `json:"signals"`
	Heuristic bool     `json:"heuristic"`
	Rationale string   `json:"rationale"`
}

// buildAppIntel produces a fast, single-call static heuristic triage briefing for AI agents:
// identity, entry points, obfuscation/packer signals, SDK fingerprints, native libs, and hotspot classes.
func (s *Server) buildAppIntel() (map[string]any, error) {
	s.mu.Lock()
	b := s.bundle
	kind := s.targetKind
	tPath := s.targetPath
	mfXML := s.manifestXML
	disableDecrypt := s.disableDecrypt
	hasRenamer := s.renamer != nil
	s.mu.Unlock()
	if b == nil {
		return nil, fmt.Errorf("%s", unsupportedTargetErr("get_app_intel", kind, "dex"))
	}

	intel := map[string]any{
		"target":          tPath,
		"dex_files":       b.DexCount(),
		"decrypt_strings": !disableDecrypt,
		"deobf_enabled":   hasRenamer,
		"analysis_scope": map[string]any{
			"mode":      "static_heuristic_triage",
			"heuristic": true,
			"notice":    "App intelligence summarizes manifest metadata, package-prefix SDK fingerprints, class-name length heuristics, and API call-site weights. Treat hotspots as starting leads for manual review, not security verdicts.",
			"incomplete_areas": []string{
				"native .so binary analysis",
				"runtime/reflection/dynamic-loaded behavior",
				"repackaged/renamed SDKs that do not match standard package prefixes",
			},
		},
	}

	// 1. Manifest identity & entry points
	if len(mfXML) > 0 {
		intel["manifest"] = summarizeManifest(mfXML)
		intel["entry_points"] = extractEntryPoints(mfXML)
	}

	// 2. Native .so libraries directly from ZIP directory (zero extraction!)
	nativeLibs := map[string][]string{}
	totalSO := 0
	if b.IsZip {
		for _, zf := range b.ZipFiles() {
			if strings.HasPrefix(zf.Name, "lib/") && strings.HasSuffix(zf.Name, ".so") {
				parts := strings.Split(zf.Name, "/")
				if len(parts) >= 3 {
					abi := parts[1]
					nativeLibs[abi] = append(nativeLibs[abi], parts[len(parts)-1])
					totalSO++
				}
			}
		}
		for abi := range nativeLibs {
			sort.Strings(nativeLibs[abi])
		}
	}
	intel["native_libs_count"] = totalSO
	if totalSO > 0 {
		intel["native_libs"] = nativeLibs
	}

	// 3. Streaming DEX stats, SDK fingerprinting, obfuscation heuristics & hotspot ranking
	var totalClasses, shortNamed, totalMethods, nativeMethods int
	var nameLenSum int
	sdkHits := map[string]bool{}
	classScores := map[string]int{}
	classSignals := map[string]map[string]bool{}
	addSig := func(cls, sig string, weight int) {
		if classSignals[cls] == nil {
			classSignals[cls] = map[string]bool{}
		}
		if !classSignals[cls][sig] {
			classSignals[cls][sig] = true
			classScores[cls] += weight
		}
	}

	sdkPrefixes := []struct {
		prefix string
		name   string
	}{
		{"okhttp3.", "OkHttp"},
		{"retrofit2.", "Retrofit"},
		{"com.android.volley.", "Volley"},
		{"io.ktor.", "Ktor"},
		{"kotlinx.coroutines.", "Kotlin Coroutines"},
		{"kotlin.", "Kotlin"},
		{"com.google.gson.", "Gson"},
		{"com.squareup.moshi.", "Moshi"},
		{"com.fasterxml.jackson.", "Jackson"},
		{"androidx.room.", "AndroidX Room"},
		{"com.google.firebase.", "Firebase"},
		{"androidx.compose.", "Jetpack Compose"},
		{"com.google.protobuf.", "Protobuf"},
		{"dagger.", "Dagger/Hilt"},
		{"androidx.work.", "WorkManager"},
		{"org.bouncycastle.", "BouncyCastle"},
		{"io.reactivex.", "RxJava"},
		{"com.facebook.react.", "React Native"},
		{"io.flutter.", "Flutter"},
	}

	var insnBuf []dex.DecodedInsn
	var reflectionCalls, dynLoadCalls, cryptoCalls, webviewCalls, execCalls int

	if err := b.ForEachDex(func(_ int, df *dex.File) error {
		// Fast SDK detection over class descriptors
		for i := uint32(0); i < df.Header.ClassDefsSize; i++ {
			cd := df.ClassDefAt(i)
			javaName := dex.DescriptorToJava(df.TypeDescriptor(cd.ClassIdx))
			totalClasses++
			simple := javaName
			if dot := strings.LastIndexByte(javaName, '.'); dot >= 0 {
				simple = javaName[dot+1:]
			}
			if dollar := strings.IndexByte(simple, '$'); dollar > 0 {
				simple = simple[:dollar]
			}
			nameLenSum += len(simple)
			if len(simple) <= 2 {
				shortNamed++
			}
			for _, sp := range sdkPrefixes {
				if strings.HasPrefix(javaName, sp.prefix) {
					sdkHits[sp.name] = true
				}
			}
		}

		// Pre-index interesting method pool entries in O(poolSize)
		mTag := make([]string, df.Header.MethodIDsSize)
		mWeight := make([]int, df.Header.MethodIDsSize)
		anyTag := false
		for i := uint32(0); i < df.Header.MethodIDsSize; i++ {
			m := df.Method(i)
			switch {
			case strings.HasPrefix(m.Class, "Ljavax/crypto/"):
				mTag[i], mWeight[i], anyTag = "crypto", 3, true
			case m.Class == "Ljava/lang/Runtime;" && m.Name == "exec",
				m.Class == "Ljava/lang/ProcessBuilder;" && m.Name == "start":
				mTag[i], mWeight[i], anyTag = "exec", 5, true
			case m.Name == "addJavascriptInterface":
				mTag[i], mWeight[i], anyTag = "webview_js_bridge", 5, true
			case strings.Contains(m.Class, "WebView") && m.Name == "loadUrl":
				mTag[i], mWeight[i], anyTag = "webview", 2, true
			case strings.Contains(m.Class, "DexClassLoader") || strings.Contains(m.Class, "PathClassLoader"):
				mTag[i], mWeight[i], anyTag = "dynamic_load", 5, true
			case m.Class == "Ljava/lang/reflect/Method;" && m.Name == "invoke":
				mTag[i], mWeight[i], anyTag = "reflection", 1, true
			case m.Class == "Ljava/lang/System;" && (m.Name == "loadLibrary" || m.Name == "load"):
				mTag[i], mWeight[i], anyTag = "jni_load", 3, true
			case strings.Contains(m.Class, "X509TrustManager") || strings.Contains(m.Class, "HostnameVerifier"):
				mTag[i], mWeight[i], anyTag = "tls", 3, true
			case strings.HasPrefix(m.Class, "Lokhttp3/") && m.Name == "newCall",
				m.Class == "Ljava/net/HttpURLConnection;":
				mTag[i], mWeight[i], anyTag = "network", 2, true
			case m.Class == "Landroid/content/SharedPreferences;":
				mTag[i], mWeight[i], anyTag = "storage", 1, true
			}
		}

		for ci := uint32(0); ci < df.Header.ClassDefsSize; ci++ {
			cd := df.ClassDefAt(ci)
			clsName := dex.DescriptorToJava(df.TypeDescriptor(cd.ClassIdx))
			cdata := df.ParseClassData(cd)
			allM := append(append([]dex.EncodedMethod(nil), cdata.DirectMethods...), cdata.VirtualMethods...)
			totalMethods += len(allM)
			for _, em := range allM {
				if em.AccessFlags&dex.AccNative != 0 {
					nativeMethods++
					addSig(clsName, "native_method", 3)
				}
				if !anyTag || em.CodeOff == 0 {
					continue
				}
				codeItem, ok := df.ParseCodeItem(em.CodeOff)
				if !ok {
					continue
				}
				insnBuf = df.DecodeInstructions(codeItem, insnBuf)
				for _, di := range insnBuf {
					if di.Op < 0x6e || di.Op > 0x78 || di.Op == 0x73 || di.B < 0 || uint32(di.B) >= df.Header.MethodIDsSize {
						continue
					}
					tag := mTag[di.B]
					if tag == "" {
						continue
					}
					addSig(clsName, tag, mWeight[di.B])
					switch tag {
					case "reflection":
						reflectionCalls++
					case "dynamic_load":
						dynLoadCalls++
					case "crypto":
						cryptoCalls++
					case "webview_js_bridge", "webview":
						webviewCalls++
					case "exec":
						execCalls++
					}
				}
			}
		}
		df.ResetCache()
		return nil
	}); err != nil {
		return nil, err
	}

	sdks := make([]string, 0, len(sdkHits))
	for k := range sdkHits {
		sdks = append(sdks, k)
	}
	sort.Strings(sdks)

	var hotspots []hotspot
	for cls, score := range classScores {
		var sigs []string
		for sg := range classSignals[cls] {
			sigs = append(sigs, sg)
		}
		sort.Strings(sigs)
		hotspots = append(hotspots, hotspot{
			Class:     cls,
			Score:     score,
			Signals:   sigs,
			Heuristic: true,
			Rationale: "Weighted sum of static API/native-method signals referenced in bytecode; inspect class to determine benign vs security-relevant usage.",
		})
	}
	sort.Slice(hotspots, func(i, j int) bool {
		if hotspots[i].Score != hotspots[j].Score {
			return hotspots[i].Score > hotspots[j].Score
		}
		return hotspots[i].Class < hotspots[j].Class
	})
	if len(hotspots) > 15 {
		hotspots = hotspots[:15]
	}

	avgNameLen := 0.0
	shortRatio := 0.0
	if totalClasses > 0 {
		avgNameLen = float64(nameLenSum) / float64(totalClasses)
		shortRatio = float64(shortNamed) / float64(totalClasses)
	}
	obfLevel := "low"
	if shortRatio >= 0.45 {
		obfLevel = "high"
	} else if shortRatio >= 0.15 || dynLoadCalls > 0 {
		obfLevel = "medium"
	}

	intel["stats"] = map[string]any{
		"classes":        totalClasses,
		"methods":        totalMethods,
		"native_methods": nativeMethods,
	}
	intel["obfuscation_signals"] = map[string]any{
		"heuristic":              true,
		"level":                  obfLevel,
		"short_class_name_ratio": fmt.Sprintf("%.1f%%", shortRatio*100),
		"avg_class_name_len":     fmt.Sprintf("%.1f", avgNameLen),
		"reflection_calls":       reflectionCalls,
		"dynamic_load_calls":     dynLoadCalls,
		"crypto_calls":           cryptoCalls,
		"webview_calls":          webviewCalls,
		"exec_calls":             execCalls,
	}
	intel["detected_sdks"] = sdks
	intel["top_hotspots"] = hotspots
	s.attachPartialMetadata(intel)
	return intel, nil
}

func extractEntryPoints(xmlData []byte) map[string]any {
	var appClass, launcher string
	var providers []string
	var curActivity, curType, curName string
	dec := xml.NewDecoder(bytes.NewReader(xmlData))
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			get := func(k string) string {
				for _, a := range t.Attr {
					if a.Name.Local == k {
						return a.Value
					}
				}
				return ""
			}
			switch t.Name.Local {
			case "application":
				appClass = get("name")
			case "activity", "activity-alias":
				curType, curName = t.Name.Local, get("name")
				curActivity = curName
			case "provider":
				if auth := get("authorities"); auth != "" {
					providers = append(providers, fmt.Sprintf("%s (authorities=%s)", get("name"), auth))
				}
			case "category":
				if get("name") == "android.intent.category.LAUNCHER" && curActivity != "" && launcher == "" {
					launcher = curActivity
				}
			}
		case xml.EndElement:
			if t.Name.Local == curType {
				curType, curName, curActivity = "", "", ""
				_ = curName
			}
		}
	}
	out := map[string]any{}
	if appClass != "" {
		out["application"] = appClass
	}
	if launcher != "" {
		out["launcher_activity"] = launcher
	}
	if len(providers) > 0 {
		out["content_providers"] = providers
	}
	return out
}

// findStringsInClass extracts ALL literal + decrypted strings used in a class (or single method).
func (s *Server) findStringsInClass(classQuery, methodFilter string) (map[string]any, error) {
	s.mu.Lock()
	b := s.bundle
	kind := s.targetKind
	disableDecrypt := s.disableDecrypt
	s.mu.Unlock()
	if b == nil {
		return nil, fmt.Errorf("%s", unsupportedTargetErr("find_strings_in_class", kind, "dex"))
	}
	nq := normalizeClassQuery(classQuery)
	lnq := strings.ToLower(nq)

	type strHit struct {
		Method    string `json:"method"`
		PC        string `json:"pc"`
		Value     string `json:"value"`
		Decrypted bool   `json:"decrypted,omitempty"`
	}
	var hits []strHit
	var foundCls string

	if err := b.ForEachDex(func(_ int, df *dex.File) error {
		if foundCls != "" {
			return nil
		}
		hitIdx := -1
		for i := uint32(0); i < df.Header.ClassDefsSize; i++ {
			cd := df.ClassDefAt(i)
			javaName := dex.DescriptorToJava(df.TypeDescriptor(cd.ClassIdx))
			if javaName == nq {
				hitIdx = int(i)
				break
			}
			if hitIdx < 0 && (strings.HasSuffix(javaName, "."+nq) || strings.ToLower(javaName) == lnq) {
				hitIdx = int(i)
			}
		}
		if hitIdx < 0 {
			df.ResetCache()
			return nil
		}
		cd := df.ClassDefAt(uint32(hitIdx))
		foundCls = dex.DescriptorToJava(df.TypeDescriptor(cd.ClassIdx))
		cdata := df.ParseClassData(cd)
		var decIdx *ir.DecryptorIndex
		if !disableDecrypt {
			decIdx = ir.BuildDecryptorIndex(df)
		}
		allM := append(append([]dex.EncodedMethod(nil), cdata.DirectMethods...), cdata.VirtualMethods...)
		for _, em := range allM {
			m := df.Method(em.MethodIdx)
			if methodFilter != "" && m.Name != methodFilter {
				continue
			}
			if em.CodeOff == 0 {
				continue
			}
			ci, ok := df.ParseCodeItem(em.CodeOff)
			if !ok {
				continue
			}
			insns := df.DecodeInstructions(ci, nil)
			mir := &ir.MethodIR{
				Dex: df, ClassDesc: df.TypeDescriptor(cd.ClassIdx), Method: m,
				AccessFlags: em.AccessFlags, Code: ci,
			}
			ir.BuildCFG(mir, insns)
			ir.BuildSSA(mir)
			ir.InferTypes(mir)

			rawPCs := map[uint32]bool{}
			for _, bb := range mir.Blocks {
				for _, ins := range bb.Insns {
					if !ins.Dead && ins.Op == ir.OpConstStr {
						rawPCs[ins.PC] = true
					}
				}
			}
			if decIdx != nil {
				ir.DecryptStrings(mir, decIdx)
			}
			for _, bb := range mir.Blocks {
				for _, ins := range bb.Insns {
					if !ins.Dead && ins.Op == ir.OpConstStr {
						hits = append(hits, strHit{
							Method:    m.Name,
							PC:        fmt.Sprintf("0x%x", ins.PC),
							Value:     ins.StrLit,
							Decrypted: !rawPCs[ins.PC],
						})
					}
				}
			}
		}
		df.ResetCache()
		return nil
	}); err != nil {
		return nil, err
	}
	if foundCls == "" {
		return nil, fmt.Errorf("class not found: %s", classQuery)
	}
	return map[string]any{
		"class":   foundCls,
		"count":   len(hits),
		"strings": hits,
	}, nil
}

// listNativeLibs lists embedded .so libraries, sizes, native Java methods, and loadLibrary sites.
func (s *Server) listNativeLibs() (map[string]any, error) {
	s.mu.Lock()
	b := s.bundle
	kind := s.targetKind
	s.mu.Unlock()
	if b == nil {
		return nil, fmt.Errorf("%s", unsupportedTargetErr("list_native_libs", kind, "dex"))
	}

	type libInfo struct {
		Path string `json:"path"`
		ABI  string `json:"abi"`
		Name string `json:"name"`
		Size uint64 `json:"size_bytes"`
	}
	libs := []libInfo{}
	if b.IsZip {
		for _, zf := range b.ZipFiles() {
			if strings.HasPrefix(zf.Name, "lib/") && strings.HasSuffix(zf.Name, ".so") {
				parts := strings.Split(zf.Name, "/")
				abi := ""
				if len(parts) >= 3 {
					abi = parts[1]
				}
				libs = append(libs, libInfo{
					Path: zf.Name,
					ABI:  abi,
					Name: parts[len(parts)-1],
					Size: zf.UncompressedSize64,
				})
			}
		}
	}

	nativeMethods := []string{}
	if err := b.ForEachDex(func(_ int, df *dex.File) error {
		for i := uint32(0); i < df.Header.ClassDefsSize && len(nativeMethods) < 100; i++ {
			cd := df.ClassDefAt(i)
			clsName := dex.DescriptorToJava(df.TypeDescriptor(cd.ClassIdx))
			cdata := df.ParseClassData(cd)
			for _, em := range append(append([]dex.EncodedMethod(nil), cdata.DirectMethods...), cdata.VirtualMethods...) {
				if em.AccessFlags&dex.AccNative != 0 {
					m := df.Method(em.MethodIdx)
					nativeMethods = append(nativeMethods, clsName+"."+m.Name)
					if len(nativeMethods) >= 100 {
						break
					}
				}
			}
		}
		df.ResetCache()
		return nil
	}); err != nil {
		return nil, err
	}
	sort.Strings(nativeMethods)
	res := map[string]any{
		"libraries":      libs,
		"native_methods": nativeMethods,
	}
	s.attachPartialMetadata(res)
	return res, nil
}
