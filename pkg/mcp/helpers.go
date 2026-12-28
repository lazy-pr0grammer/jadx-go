package mcp

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/skylot/jadx/jadx-go/pkg/dex"
	"github.com/skylot/jadx/jadx-go/pkg/ir"
	"github.com/skylot/jadx/jadx-go/pkg/jvm"
	"github.com/skylot/jadx/jadx-go/pkg/smali"
)

func toJSON(v any) (string, bool) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err.Error(), true
	}
	return string(b), false
}

func truncateText(s string, maxChars int) (string, bool) {
	if maxChars <= 0 {
		maxChars = defaultMaxChars
	}
	if len(s) <= maxChars {
		return s, false
	}
	return s[:maxChars] + fmt.Sprintf("\n... [truncated %d chars; use line_start/line_end or smaller filter]", len(s)-maxChars), true
}

func sliceLines(s string, start, end int) (string, int) {
	lines := strings.Split(s, "\n")
	total := len(lines)
	if start <= 0 && end <= 0 {
		return s, total
	}
	if start <= 0 {
		start = 1
	}
	if end <= 0 || end > total {
		end = total
	}
	if start > total {
		return "", total
	}
	var out strings.Builder
	for i := start; i <= end; i++ {
		fmt.Fprintf(&out, "%d: %s\n", i, lines[i-1])
	}
	return out.String(), total
}

// normalizeClassQuery converts "com.foo.Bar", "com/foo/Bar", or "Lcom/foo/Bar;" to DEX descriptor matching form.
func normalizeClassQuery(q string) string {
	q = strings.TrimSpace(q)
	q = strings.TrimPrefix(q, "L")
	q = strings.TrimSuffix(q, ";")
	q = strings.TrimSuffix(q, ".java")
	q = strings.ReplaceAll(q, "/", ".")
	return q
}

// decompileOneClass returns clean Java source for a single class from the bundle (zero persistent AST retention).
func (s *Server) decompileOneClass(query string) (classDesc string, source string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bundle == nil {
		return "", "", fmt.Errorf("%s", unsupportedTargetErr("decompile_class", s.targetKind, "dex", "jvm", "smali"))
	}

	nq := normalizeClassQuery(query)
	lnq := strings.ToLower(nq)
	var out string
	var matched string
	err = s.bundle.ForEachDex(func(_ int, df *dex.File) error {
		if matched != "" {
			return nil
		}
		hitIdx := -1
		for i := uint32(0); i < df.Header.ClassDefsSize; i++ {
			cd := df.ClassDefAt(i)
			desc := df.TypeDescriptor(cd.ClassIdx)
			javaName := dex.DescriptorToJava(desc)
			if javaName == nq {
				hitIdx = int(i)
				matched = desc
				break
			}
			if hitIdx < 0 && (strings.HasSuffix(javaName, "."+nq) || strings.ToLower(javaName) == lnq) {
				hitIdx = int(i)
				matched = desc
			}
		}
		if hitIdx < 0 {
			df.ResetCache()
			return nil
		}
		var decIdx *ir.DecryptorIndex
		if !s.disableDecrypt {
			decIdx = ir.BuildDecryptorIndex(df)
		}
		innerIdx := ir.BuildInnerIndex(df)
		var resLookup func(uint32) (string, bool)
		if s.resTable != nil {
			resLookup = s.resTable.ResolveJavaR
		}
		cg := ir.ClassCodegen{
			Dex:          df,
			ResLookup:    resLookup,
			Clsp:         s.cfg.Clsp,
			Renamer:      s.renamer,
			Decryptors:   decIdx,
			EnumSwitches: ir.BuildEnumSwitchIndex(df),
		}
		var buf bytes.Buffer
		cd := df.ClassDefAt(uint32(hitIdx))
		cg.EmitClassWithInners(cd, innerIdx, nil, &buf)
		out = buf.String()
		df.ResetCache()
		return nil
	})
	if err != nil {
		return "", "", err
	}
	if matched == "" {
		return "", "", fmt.Errorf("class not found: %s", query)
	}
	return matched, out, nil
}

// decompileOneMethod decompiles ONLY the selected method(s) directly via method-level IR/codegen
// across DEX/APK, JVM (.class/.jar/.aar), and Smali targets — without emitting unrelated methods.
func (s *Server) decompileOneMethod(classQuery, methodName string, paramCount int, signature string) (string, error) {
	s.mu.Lock()
	kind := s.targetKind
	tPath := s.targetPath
	b := s.bundle
	clspG := s.cfg.Clsp
	renamer := s.renamer
	disableDecrypt := s.disableDecrypt
	resTable := s.resTable
	maxRes := s.maxResBytes()
	s.mu.Unlock()

	switch kind {
	case "jvm":
		cf, err := jvm.LoadClassFromTarget(tPath, classQuery, maxRes)
		if err != nil {
			return "", err
		}
		clsSimple := shortJavaType("L" + cf.ThisClass + ";")
		ext := cf.ToExternalClassFiltered(clspG, func(m *jvm.MethodInfo) bool {
			params, ret := jvm.ParseMethodDescriptor(m.Desc)
			return ir.MatchMethodSelector(m.Name, clsSimple, ret, params, methodName, paramCount, signature)
		})
		if len(ext.Methods) == 0 {
			return "", fmt.Errorf("method %s not found in %s (try get_class_outline first)", methodName, classQuery)
		}
		cg := ir.ClassCodegen{Clsp: clspG, Renamer: renamer}
		parts := make([]string, 0, len(ext.Methods))
		for i := range ext.Methods {
			parts = append(parts, cg.EmitSingleExternalMethod(ext, i))
		}
		return strings.Join(parts, "\n\n"), nil

	case "smali":
		cls, err := smali.LoadClassFromTarget(tPath, classQuery)
		if err != nil {
			return "", err
		}
		clsSimple := shortJavaType(cls.Descriptor)
		ext := smali.ToExternalClassFiltered(cls, func(m *smali.Method) bool {
			return ir.MatchMethodSelector(m.Name, clsSimple, m.ReturnDesc, m.ParamDescs, methodName, paramCount, signature)
		})
		if len(ext.Methods) == 0 {
			return "", fmt.Errorf("method %s not found in %s (try get_class_outline first)", methodName, classQuery)
		}
		cg := ir.ClassCodegen{Clsp: clspG, Renamer: renamer}
		parts := make([]string, 0, len(ext.Methods))
		for i := range ext.Methods {
			parts = append(parts, cg.EmitSingleExternalMethod(ext, i))
		}
		return strings.Join(parts, "\n\n"), nil

	case "dex":
		if b == nil {
			return "", fmt.Errorf("no DEX bundle loaded")
		}
		nq := normalizeClassQuery(classQuery)
		lnq := strings.ToLower(nq)
		var snippets []string
		var classFound bool

		err := b.ForEachDex(func(_ int, df *dex.File) error {
			if classFound {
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
			classFound = true
			cd := df.ClassDefAt(uint32(hitIdx))
			clsSimple := shortJavaType(df.TypeDescriptor(cd.ClassIdx))
			cdata := df.ParseClassData(cd)
			allM := append(append([]dex.EncodedMethod(nil), cdata.DirectMethods...), cdata.VirtualMethods...)
			var matched []dex.EncodedMethod
			for _, em := range allM {
				m := df.Method(em.MethodIdx)
				if ir.MatchMethodSelector(m.Name, clsSimple, m.ReturnType, m.Params, methodName, paramCount, signature) {
					matched = append(matched, em)
				}
			}
			if len(matched) == 0 {
				df.ResetCache()
				return nil
			}
			var decIdx *ir.DecryptorIndex
			if !disableDecrypt {
				decIdx = ir.BuildDecryptorIndex(df)
			}
			innerIdx := ir.BuildInnerIndex(df)
			var resLookup func(uint32) (string, bool)
			if resTable != nil {
				resLookup = resTable.ResolveJavaR
			}
			cg := ir.ClassCodegen{
				Dex:          df,
				ResLookup:    resLookup,
				Clsp:         clspG,
				Renamer:      renamer,
				Decryptors:   decIdx,
				EnumSwitches: ir.BuildEnumSwitchIndex(df),
			}
			for _, em := range matched {
				snippets = append(snippets, cg.EmitSingleDexMethod(cd, em, innerIdx))
			}
			df.ResetCache()
			return nil
		})
		if err != nil {
			return "", err
		}
		if !classFound {
			return "", fmt.Errorf("class not found: %s", classQuery)
		}
		if len(snippets) == 0 {
			return "", fmt.Errorf("method %s not found in %s (try get_class_outline first)", methodName, classQuery)
		}
		return strings.Join(snippets, "\n\n"), nil

	default:
		return "", fmt.Errorf("%s", unsupportedTargetErr("decompile_method", kind, "dex", "jvm", "smali"))
	}
}

// buildClassOutline returns a token-efficient skeleton (modifiers, fields, method signatures, zero bodies)
// across DEX/APK, JVM (.class/.jar/.aar), and Smali targets.
func (s *Server) buildClassOutline(query string) (map[string]any, error) {
	s.mu.Lock()
	kind := s.targetKind
	tPath := s.targetPath
	b := s.bundle
	maxRes := s.maxResBytes()
	s.mu.Unlock()

	if kind == "jvm" {
		cf, err := jvm.LoadClassFromTarget(tPath, query, maxRes)
		if err != nil {
			return nil, err
		}
		fields := make([]string, 0, len(cf.Fields))
		for _, f := range cf.Fields {
			prefix := ""
			if uint32(f.AccessFlags)&dex.AccStatic != 0 {
				prefix += "static "
			}
			if uint32(f.AccessFlags)&dex.AccFinal != 0 {
				prefix += "final "
			}
			fields = append(fields, fmt.Sprintf("%s%s %s", prefix, shortJavaType(f.Desc), f.Name))
		}
		methods := make([]map[string]any, 0, len(cf.Methods))
		for _, m := range cf.Methods {
			params, ret := jvm.ParseMethodDescriptor(m.Desc)
			shortParams := make([]string, len(params))
			for i, p := range params {
				shortParams[i] = shortJavaType(p)
			}
			methods = append(methods, map[string]any{
				"name":       m.Name,
				"signature":  fmt.Sprintf("%s %s(%s)", shortJavaType(ret), m.Name, strings.Join(shortParams, ", ")),
				"descriptor": m.Desc,
				"params":     len(params),
				"flags":      formatMemberFlags(uint32(m.AccessFlags)),
				"has_code":   m.Code != nil && len(m.Code.Code) > 0,
			})
		}
		ifaces := make([]string, len(cf.Interfaces))
		for i, ifc := range cf.Interfaces {
			ifaces[i] = strings.ReplaceAll(ifc, "/", ".")
		}
		return map[string]any{
			"class":      strings.ReplaceAll(cf.ThisClass, "/", "."),
			"kind":       "jvm",
			"superclass": strings.ReplaceAll(cf.SuperClass, "/", "."),
			"interfaces": ifaces,
			"fields":     fields,
			"methods":    methods,
		}, nil
	}

	if kind == "smali" {
		cls, err := smali.LoadClassFromTarget(tPath, query)
		if err != nil {
			return nil, err
		}
		fields := make([]string, 0, len(cls.Fields))
		for _, f := range cls.Fields {
			prefix := ""
			if f.AccessFlags&dex.AccStatic != 0 {
				prefix += "static "
			}
			if f.AccessFlags&dex.AccFinal != 0 {
				prefix += "final "
			}
			fields = append(fields, fmt.Sprintf("%s%s %s", prefix, shortJavaType(f.TypeDesc), f.Name))
		}
		methods := make([]map[string]any, 0, len(cls.Methods))
		for _, m := range cls.Methods {
			shortParams := make([]string, len(m.ParamDescs))
			for i, p := range m.ParamDescs {
				shortParams[i] = shortJavaType(p)
			}
			methods = append(methods, map[string]any{
				"name":       m.Name,
				"signature":  fmt.Sprintf("%s %s(%s)", shortJavaType(m.ReturnDesc), m.Name, strings.Join(shortParams, ", ")),
				"descriptor": "(" + strings.Join(m.ParamDescs, "") + ")" + m.ReturnDesc,
				"params":     len(m.ParamDescs),
				"flags":      formatMemberFlags(m.AccessFlags),
				"has_code":   len(m.Insns) > 0,
			})
		}
		ifaces := make([]string, len(cls.Interfaces))
		for i, ifc := range cls.Interfaces {
			ifaces[i] = dex.DescriptorToJava(ifc)
		}
		return map[string]any{
			"class":      dex.DescriptorToJava(cls.Descriptor),
			"kind":       "smali",
			"superclass": dex.DescriptorToJava(cls.SuperDesc),
			"interfaces": ifaces,
			"fields":     fields,
			"methods":    methods,
		}, nil
	}

	if b == nil {
		return nil, fmt.Errorf("%s", unsupportedTargetErr("get_class_outline", kind, "dex", "jvm", "smali"))
	}

	nq := normalizeClassQuery(query)
	lnq := strings.ToLower(nq)
	var result map[string]any

	err := b.ForEachDex(func(_ int, df *dex.File) error {
		if result != nil {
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
		cdata := df.ParseClassData(cd)
		clsDesc := df.TypeDescriptor(cd.ClassIdx)
		var sup string
		if cd.SuperclassIdx != dex.NoIndex {
			sup = dex.DescriptorToJava(df.TypeDescriptor(cd.SuperclassIdx))
		}
		var ifaces []string
		for _, ifc := range df.ClassInterfaces(cd) {
			ifaces = append(ifaces, dex.DescriptorToJava(ifc))
		}

		var fields []string
		for _, ef := range append(append([]dex.EncodedField(nil), cdata.StaticFields...), cdata.InstanceFields...) {
			f := df.Field(ef.FieldIdx)
			prefix := ""
			if ef.AccessFlags&dex.AccStatic != 0 {
				prefix += "static "
			}
			if ef.AccessFlags&dex.AccFinal != 0 {
				prefix += "final "
			}
			fields = append(fields, fmt.Sprintf("%s%s %s", prefix, shortJavaType(f.Type), f.Name))
		}

		var methods []map[string]any
		allM := append(append([]dex.EncodedMethod(nil), cdata.DirectMethods...), cdata.VirtualMethods...)
		for _, em := range allM {
			m := df.Method(em.MethodIdx)
			var params []string
			for _, p := range m.Params {
				params = append(params, shortJavaType(p))
			}
			methods = append(methods, map[string]any{
				"name":       m.Name,
				"signature":  fmt.Sprintf("%s %s(%s)", shortJavaType(m.ReturnType), m.Name, strings.Join(params, ", ")),
				"descriptor": "(" + strings.Join(m.Params, "") + ")" + m.ReturnType,
				"params":     len(m.Params),
				"flags":      formatMemberFlags(em.AccessFlags),
				"has_code":   em.CodeOff != 0,
			})
		}

		innerIdx := ir.BuildInnerIndex(df)
		var inners []string
		for _, ci := range innerIdx.Children[cd.Index] {
			inners = append(inners, dex.DescriptorToJava(df.TypeDescriptor(df.ClassDefAt(ci).ClassIdx)))
		}

		result = map[string]any{
			"class":         dex.DescriptorToJava(clsDesc),
			"dex":           df.Name,
			"superclass":    sup,
			"interfaces":    ifaces,
			"fields":        fields,
			"methods":       methods,
			"inner_classes": inners,
		}
		if ktMeta := ir.ExtractKotlinMetadata(cdata.Annotations); ktMeta != nil {
			kmOut := map[string]any{
				"kind": ktMeta.KindName(),
			}
			if ktMeta.FQName != "" {
				kmOut["fq_name"] = ktMeta.FQName
			}
			if ktMeta.SourceFile != "" {
				kmOut["source_file"] = ktMeta.SourceFile
			}
			if ktMeta.IsDataCls {
				kmOut["is_data_class"] = true
			}
			if ktMeta.IsObject {
				kmOut["is_object"] = true
			}
			if ktMeta.IsSealed {
				kmOut["is_sealed"] = true
			}
			if ktMeta.CompanionName != "" {
				kmOut["companion"] = ktMeta.CompanionName
			}
			if len(ktMeta.Properties) > 0 {
				kmOut["properties"] = ktMeta.Properties
			}
			if len(ktMeta.Functions) > 0 {
				kmOut["functions"] = ktMeta.Functions
			}
			result["kotlin_metadata"] = kmOut
		}
		df.ResetCache()
		return nil
	})
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, fmt.Errorf("class not found: %s", query)
	}
	return result, nil
}

func formatMemberFlags(acc uint32) string {
	var flags []string
	if acc&dex.AccPublic != 0 {
		flags = append(flags, "public")
	} else if acc&dex.AccPrivate != 0 {
		flags = append(flags, "private")
	} else if acc&dex.AccProtected != 0 {
		flags = append(flags, "protected")
	}
	if acc&dex.AccStatic != 0 {
		flags = append(flags, "static")
	}
	if acc&dex.AccNative != 0 {
		flags = append(flags, "native")
	}
	return strings.Join(flags, " ")
}

func shortJavaType(desc string) string {
	j := dex.DescriptorToJava(desc)
	if dot := strings.LastIndexByte(j, '.'); dot >= 0 {
		return j[dot+1:]
	}
	return j
}

type manifestSummary struct {
	Package            string   `json:"package"`
	VersionName        string   `json:"version_name,omitempty"`
	VersionCode        string   `json:"version_code,omitempty"`
	MinSDK             string   `json:"min_sdk,omitempty"`
	TargetSDK          string   `json:"target_sdk,omitempty"`
	Debuggable         bool     `json:"debuggable,omitempty"`
	AllowBackup        string   `json:"allow_backup,omitempty"`
	UsesCleartext      string   `json:"uses_cleartext_traffic,omitempty"`
	Permissions        []string `json:"permissions,omitempty"`
	ExportedComponents []string `json:"exported_components,omitempty"`
}

func summarizeManifest(xmlData []byte) manifestSummary {
	var ms manifestSummary
	dec := xml.NewDecoder(bytes.NewReader(xmlData))
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		getAttr := func(name string) string {
			for _, a := range se.Attr {
				if a.Name.Local == name {
					return a.Value
				}
			}
			return ""
		}
		switch se.Name.Local {
		case "manifest":
			ms.Package = getAttr("package")
			ms.VersionName = getAttr("versionName")
			ms.VersionCode = getAttr("versionCode")
		case "uses-sdk":
			ms.MinSDK = getAttr("minSdkVersion")
			ms.TargetSDK = getAttr("targetSdkVersion")
		case "application":
			if v := getAttr("debuggable"); v == "true" {
				ms.Debuggable = true
			}
			ms.AllowBackup = getAttr("allowBackup")
			ms.UsesCleartext = getAttr("usesCleartextTraffic")
		case "uses-permission":
			if p := getAttr("name"); p != "" {
				ms.Permissions = append(ms.Permissions, p)
			}
		case "activity", "activity-alias", "service", "receiver", "provider":
			if getAttr("exported") == "true" {
				if nm := getAttr("name"); nm != "" {
					ms.ExportedComponents = append(ms.ExportedComponents, se.Name.Local+": "+nm)
				}
			}
		}
	}
	sort.Strings(ms.Permissions)
	sort.Strings(ms.ExportedComponents)
	return ms
}

var (
	reURL    = regexp.MustCompile(`https?://[^\s"'<>]{4,120}`)
	reSecret = regexp.MustCompile(`(?i)(api[_-]?key|secret|bearer\s+[a-z0-9._-]{8,}|AIza[0-9A-Za-z_-]{20,}|ghp_[0-9A-Za-z]{20,}|-----BEGIN [A-Z ]+PRIVATE KEY-----)`)
)

type securityFinding struct {
	Category         string `json:"category"`
	Value            string `json:"value"`
	EvidenceLocation string `json:"evidence_location"`
	Heuristic        string `json:"heuristic"`
	Confidence       string `json:"confidence"` // "low" | "medium" | "high"
	Rationale        string `json:"rationale"`
}

func (s *Server) runSecurityScan(maxPerCategory int) (map[string]any, error) {
	if maxPerCategory <= 0 {
		maxPerCategory = 25
	}
	s.mu.Lock()
	b := s.bundle
	kind := s.targetKind
	tPath := s.targetPath
	mfXML := s.manifestXML
	s.mu.Unlock()
	if b == nil {
		return nil, fmt.Errorf("%s", unsupportedTargetErr("security_scan", kind, "dex"))
	}

	categories := map[string][]string{}
	seen := map[string]map[string]bool{}
	var detailed []securityFinding
	add := func(cat, val, loc, heuristic, confidence, rationale string) {
		val = strings.TrimSpace(val)
		if val == "" || len(categories[cat]) >= maxPerCategory {
			return
		}
		if seen[cat] == nil {
			seen[cat] = map[string]bool{}
		}
		if seen[cat][val] {
			return
		}
		seen[cat][val] = true
		categories[cat] = append(categories[cat], val)
		detailed = append(detailed, securityFinding{
			Category:         cat,
			Value:            val,
			EvidenceLocation: loc,
			Heuristic:        heuristic,
			Confidence:       confidence,
			Rationale:        rationale,
		})
	}

	// Manifest flags
	if len(mfXML) > 0 {
		ms := summarizeManifest(mfXML)
		if ms.Debuggable {
			add("manifest_flags", "android:debuggable=true", "AndroidManifest.xml:<application>",
				"manifest_flag_debuggable", "high", "Manifest explicitly sets android:debuggable=true; verify whether build is non-production.")
		}
		if ms.UsesCleartext == "true" {
			add("manifest_flags", "android:usesCleartextTraffic=true", "AndroidManifest.xml:<application>",
				"manifest_flag_cleartext", "medium", "Manifest permits cleartext HTTP traffic; verify network_security_config and endpoints.")
		}
		if ms.AllowBackup == "true" {
			add("manifest_flags", "android:allowBackup=true", "AndroidManifest.xml:<application>",
				"manifest_flag_allow_backup", "low", "Manifest sets android:allowBackup=true; impact depends on sensitive data stored locally and backup rules.")
		}
		for _, ec := range ms.ExportedComponents {
			add("exported_components", ec, "AndroidManifest.xml",
				"manifest_exported_component", "medium", "Component is marked android:exported=true; verify intent validation and permissions.")
		}
	}

	// Streaming DEX string & API triage with call-site evidence
	var insnBuf []dex.DecodedInsn
	err := b.ForEachDex(func(_ int, df *dex.File) error {
		for i := uint32(0); i < df.Header.StringIDsSize; i++ {
			str := df.String(i)
			if len(str) < 6 || len(str) > 300 {
				continue
			}
			loc := fmt.Sprintf("%s:string_pool#%d", df.Name, i)
			if u := reURL.FindString(str); u != "" {
				add("urls", u, loc, "regex_http_url", "medium",
					"Literal HTTP/HTTPS URL in DEX string pool; may be documentation, XML schema, or runtime endpoint.")
			}
			if reSecret.MatchString(str) {
				add("potential_secrets", str, loc, "regex_secret_keyword_or_token", "low",
					"Pattern match on secret keyword or token prefix; requires manual inspection to distinguish real credentials from UI labels or placeholders.")
			}
		}

		type apiTag struct {
			cat        string
			full       string
			heuristic  string
			confidence string
			rationale  string
		}
		mTags := make([]*apiTag, df.Header.MethodIDsSize)
		anyTag := false
		for i := uint32(0); i < df.Header.MethodIDsSize; i++ {
			m := df.Method(i)
			full := dex.DescriptorToJava(m.Class) + "." + m.Name
			switch {
			case m.Name == "addJavascriptInterface" || (strings.Contains(m.Class, "WebView") && m.Name == "setJavaScriptEnabled"):
				mTags[i] = &apiTag{"webview_risks", full, "api_ref_webview_js", "medium",
					"WebView JavaScript/bridge API reference; benign when loading trusted local/HTTPS content, risky with untrusted origins."}
				anyTag = true
			case strings.HasPrefix(m.Class, "Ljavax/crypto/") || m.Class == "Ljava/security/MessageDigest;":
				mTags[i] = &apiTag{"crypto_apis", full, "api_ref_crypto", "low",
					"Standard cryptography API reference (not a vulnerability by itself); inspect cipher mode, key management, and hash algorithm at call site."}
				anyTag = true
			case m.Class == "Ljava/lang/Runtime;" && m.Name == "exec",
				m.Class == "Ljava/lang/ProcessBuilder;" && m.Name == "start":
				mTags[i] = &apiTag{"exec_apis", full, "api_ref_process_exec", "medium",
					"OS process execution API reference; inspect whether command arguments are attacker-controlled."}
				anyTag = true
			case strings.Contains(m.Class, "DexClassLoader") || strings.Contains(m.Class, "PathClassLoader"):
				mTags[i] = &apiTag{"dynamic_loading", full, "api_ref_dynamic_classloader", "medium",
					"Dynamic DEX/class loader reference; verify source integrity and storage permissions of loaded code."}
				anyTag = true
			case strings.Contains(m.Class, "X509TrustManager") || strings.Contains(m.Class, "HostnameVerifier"):
				mTags[i] = &apiTag{"tls_apis", full, "api_ref_custom_tls", "medium",
					"Custom TLS trust/hostname verifier API reference; verify certificate chain and hostname checks are not bypassed."}
				anyTag = true
			case m.Class == "Ljava/lang/System;" && (m.Name == "loadLibrary" || m.Name == "load"):
				mTags[i] = &apiTag{"native_libs", full, "api_ref_native_load", "low",
					"Native library load reference; native .so code is outside DEX static analysis scope."}
				anyTag = true
			}
		}

		// Attribute API hits to concrete bytecode call sites when present
		foundCallSite := make([]bool, df.Header.MethodIDsSize)
		if anyTag {
			for ci := uint32(0); ci < df.Header.ClassDefsSize; ci++ {
				cd := df.ClassDefAt(ci)
				clsName := dex.DescriptorToJava(df.TypeDescriptor(cd.ClassIdx))
				cdata := df.ParseClassData(cd)
				allM := append(append([]dex.EncodedMethod(nil), cdata.DirectMethods...), cdata.VirtualMethods...)
				for _, em := range allM {
					if em.CodeOff == 0 {
						continue
					}
					codeItem, ok := df.ParseCodeItem(em.CodeOff)
					if !ok {
						continue
					}
					mthName := clsName + "." + df.Method(em.MethodIdx).Name
					insnBuf = df.DecodeInstructions(codeItem, insnBuf)
					for _, di := range insnBuf {
						if di.Op < 0x6e || di.Op > 0x78 || di.Op == 0x73 || di.B < 0 || uint32(di.B) >= df.Header.MethodIDsSize {
							continue
						}
						if tag := mTags[di.B]; tag != nil {
							foundCallSite[di.B] = true
							loc := fmt.Sprintf("%s:%s@0x%x", df.Name, mthName, di.PC)
							add(tag.cat, tag.full, loc, tag.heuristic, tag.confidence, tag.rationale)
						}
					}
				}
			}
			// Fallback for APIs present in method_ids pool without a direct invoke site (e.g. overridden interface)
			for i, tag := range mTags {
				if tag != nil && !foundCallSite[i] {
					loc := fmt.Sprintf("%s:method_id#%d", df.Name, i)
					add(tag.cat, tag.full, loc, tag.heuristic, tag.confidence, tag.rationale)
				}
			}
		}
		df.ResetCache()
		return nil
	})
	if err != nil {
		return nil, err
	}

	// Sort each slice for deterministic output
	for k := range categories {
		sort.Strings(categories[k])
	}
	res := map[string]any{
		"target": tPath,
		"analysis_scope": map[string]any{
			"mode":      "static_heuristic_triage",
			"heuristic": true,
			"notice":    "Findings are static triage leads based on manifest attributes, string patterns, and API references — not confirmed vulnerabilities. Absence of findings is not proof of safety.",
			"incomplete_areas": []string{
				"native .so binary code",
				"reflection, dynamic proxies, and runtime-loaded code",
				"encrypted/obfuscated strings not decoded in raw string pools",
				"control-flow/data-flow taint reachability and server-side controls",
			},
		},
		"findings":          categories,
		"detailed_findings": detailed,
	}
	s.attachPartialMetadata(res)
	return res, nil
}

func parseResID(s string) (uint32, bool) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		v, err := strconv.ParseUint(s[2:], 16, 32)
		return uint32(v), err == nil
	}
	v, err := strconv.ParseUint(s, 10, 32)
	return uint32(v), err == nil
}
