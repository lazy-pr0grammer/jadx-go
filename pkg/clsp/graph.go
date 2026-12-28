package clsp

import (
	"strings"
	"sync"
)

// Graph is an ultra-compact, integer-indexed class hierarchy & override lookup graph.
// Unlike Java ClspGraph, it does NOT materialize eager transitive superTypesCache or
// implementsCache maps, keeping memory footprint ~2-3 MiB for the entire Android SDK.
type Graph struct {
	APILevel     int
	FullAPILevel int

	mu            sync.RWMutex
	names         []string
	nameToID      map[string]int32
	parents       [][]int32
	methods       map[uint64]struct{} // (clsID<<32)|fnv32(name, paramCount)
	sdkClassCount int32               // IDs < sdkClassCount come from core.jcst (Android/JDK SDK)
}

// NewGraph creates an empty classpath graph pre-sized for capClasses classes.
func NewGraph(capClasses int) *Graph {
	if capClasses < 16 {
		capClasses = 16
	}
	return &Graph{
		names:    make([]string, 0, capClasses),
		nameToID: make(map[string]int32, capClasses),
		parents:  make([][]int32, 0, capClasses),
		methods:  make(map[uint64]struct{}, capClasses*4),
	}
}

func (g *Graph) addInternal(dottedName string) int32 {
	if id, ok := g.nameToID[dottedName]; ok {
		return id
	}
	id := int32(len(g.names))
	g.names = append(g.names, dottedName)
	g.parents = append(g.parents, nil)
	g.nameToID[dottedName] = id
	return id
}

func (g *Graph) addMethodKey(clsID int32, name string, paramCount int) {
	g.methods[hashMethodSig(clsID, name, paramCount)] = struct{}{}
}

// ClassCount returns total known classes in the graph.
func (g *Graph) ClassCount() int {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return len(g.names)
}

// AddAppClass registers an application class's hierarchy into the graph.
func (g *Graph) AddAppClass(desc, superDesc string, ifaceDescs []string) {
	if g == nil || desc == "" {
		return
	}
	clsName := descToDotted(desc)
	g.mu.Lock()
	defer g.mu.Unlock()
	id := g.addInternal(clsName)
	var pids []int32
	if superDesc != "" {
		pids = append(pids, g.addInternal(descToDotted(superDesc)))
	}
	for _, ifc := range ifaceDescs {
		if ifc != "" {
			pids = append(pids, g.addInternal(descToDotted(ifc)))
		}
	}
	g.parents[id] = pids
}

// AddAppMethod registers an overridable method from an application class.
func (g *Graph) AddAppMethod(clsDesc, name string, paramCount int) {
	if g == nil || name == "<init>" || name == "<clinit>" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	id := g.addInternal(descToDotted(clsDesc))
	g.addMethodKey(id, name, paramCount)
}

// IsSubtype returns true if subDesc is equal to or inherits/implements supDesc.
func (g *Graph) IsSubtype(subDesc, supDesc string) bool {
	if g == nil || subDesc == "" || supDesc == "" {
		return false
	}
	if subDesc == supDesc {
		return true
	}
	if supDesc == "Ljava/lang/Object;" {
		return true
	}
	subName := descToDotted(subDesc)
	supName := descToDotted(supDesc)

	g.mu.RLock()
	defer g.mu.RUnlock()
	subID, ok1 := g.nameToID[subName]
	supID, ok2 := g.nameToID[supName]
	if !ok1 || !ok2 {
		return false
	}
	return g.isSubtypeID(subID, supID)
}

func (g *Graph) isSubtypeID(subID, supID int32) bool {
	if subID == supID {
		return true
	}
	// Small stack DFS (depth of Java class hierarchies is typically < 15)
	var stack [32]int32
	sp := 0
	for _, p := range g.parents[subID] {
		if sp < len(stack) {
			stack[sp] = p
			sp++
		}
	}
	var visited [64]int32
	vCount := 0
	for sp > 0 {
		sp--
		cur := stack[sp]
		if cur == supID {
			return true
		}
		seen := false
		for i := 0; i < vCount; i++ {
			if visited[i] == cur {
				seen = true
				break
			}
		}
		if seen {
			continue
		}
		if vCount < len(visited) {
			visited[vCount] = cur
			vCount++
		}
		for _, p := range g.parents[cur] {
			if sp < len(stack) {
				stack[sp] = p
				sp++
			}
		}
	}
	return false
}

// CommonAncestor returns the closest common supertype DEX descriptor of aDesc and bDesc,
// or "Ljava/lang/Object;" if none more specific is found.
func (g *Graph) CommonAncestor(aDesc, bDesc string) string {
	if aDesc == bDesc {
		return aDesc
	}
	if g == nil {
		return "Ljava/lang/Object;"
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	aID, ok1 := g.nameToID[descToDotted(aDesc)]
	bID, ok2 := g.nameToID[descToDotted(bDesc)]
	if !ok1 || !ok2 {
		return "Ljava/lang/Object;"
	}
	if g.isSubtypeID(aID, bID) {
		return bDesc
	}
	if g.isSubtypeID(bID, aID) {
		return aDesc
	}

	// 1. Prefer concrete/abstract superclass chain (parents[0]) before marker interfaces like Cloneable/Serializable
	objID, hasObj := g.nameToID["java.lang.Object"]
	superA := make(map[int32]bool, 8)
	cur := aID
	for steps := 0; steps < 32; steps++ {
		if hasObj && cur == objID {
			break
		}
		superA[cur] = true
		if len(g.parents[cur]) == 0 {
			break
		}
		cur = g.parents[cur][0]
	}
	cur = bID
	for steps := 0; steps < 32; steps++ {
		if hasObj && cur == objID {
			break
		}
		if superA[cur] {
			return dottedToDesc(g.names[cur])
		}
		if len(g.parents[cur]) == 0 {
			break
		}
		cur = g.parents[cur][0]
	}

	// 2. Fallback: BFS over all ancestors (interfaces), deprioritizing Cloneable/Serializable
	ancA := make(map[int32]bool, 16)
	qA := []int32{aID}
	for len(qA) > 0 {
		u := qA[0]
		qA = qA[1:]
		if ancA[u] {
			continue
		}
		ancA[u] = true
		qA = append(qA, g.parents[u]...)
	}

	seenB := make(map[int32]bool, 16)
	qB := []int32{bID}
	markerFallback := ""
	for len(qB) > 0 {
		u := qB[0]
		qB = qB[1:]
		if seenB[u] {
			continue
		}
		seenB[u] = true
		if ancA[u] && (!hasObj || u != objID) {
			nm := g.names[u]
			if nm == "java.io.Serializable" || nm == "java.lang.Cloneable" {
				if markerFallback == "" {
					markerFallback = dottedToDesc(nm)
				}
			} else {
				return dottedToDesc(nm)
			}
		}
		qB = append(qB, g.parents[u]...)
	}
	if markerFallback != "" {
		return markerFallback
	}
	return "Ljava/lang/Object;"
}

// FindAncestorMethodOwner searches superclasses and interfaces of clsDesc for a method
// matching (methodName, paramCount). If any matching ancestor is an SDK/framework class
// (loaded from core.jcst), isSDK is returned as true so deobfuscation never renames SDK overrides.
// Otherwise ownerDesc is the topmost app ancestor declaring the method.
func (g *Graph) FindAncestorMethodOwner(clsDesc, methodName string, paramCount int) (ownerDesc string, isSDK bool, found bool) {
	if g == nil || methodName == "<init>" || methodName == "<clinit>" {
		return "", false, false
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	id, ok := g.nameToID[descToDotted(clsDesc)]
	if !ok {
		if objID, hasObj := g.nameToID["java.lang.Object"]; hasObj {
			if _, ok := g.methods[hashMethodSig(objID, methodName, paramCount)]; ok {
				return "Ljava/lang/Object;", objID < g.sdkClassCount, true
			}
		}
		return "", false, false
	}
	seen := make(map[int32]bool, 16)
	q := append([]int32(nil), g.parents[id]...)
	topAppOwner := int32(-1)
	for len(q) > 0 {
		u := q[0]
		q = q[1:]
		if seen[u] {
			continue
		}
		seen[u] = true
		if _, ok := g.methods[hashMethodSig(u, methodName, paramCount)]; ok {
			if u < g.sdkClassCount || isSDKDottedName(g.names[u]) {
				return dottedToDesc(g.names[u]), true, true
			}
			topAppOwner = u
		}
		q = append(q, g.parents[u]...)
	}
	if topAppOwner >= 0 {
		return dottedToDesc(g.names[topAppOwner]), false, true
	}
	return "", false, false
}

func isSDKDottedName(dotted string) bool {
	return strings.HasPrefix(dotted, "java.") ||
		strings.HasPrefix(dotted, "javax.") ||
		strings.HasPrefix(dotted, "android.") ||
		strings.HasPrefix(dotted, "androidx.") ||
		strings.HasPrefix(dotted, "kotlin.")
}

// IsOverride returns true if any superclass or interface of clsDesc declares an overridable
// method with the given name and parameter count.
func (g *Graph) IsOverride(clsDesc, methodName string, paramCount int) bool {
	if g == nil || methodName == "<init>" || methodName == "<clinit>" {
		return false
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	id, ok := g.nameToID[descToDotted(clsDesc)]
	if !ok {
		// Unregistered classes implicitly extend java.lang.Object
		if objID, hasObj := g.nameToID["java.lang.Object"]; hasObj {
			_, found := g.methods[hashMethodSig(objID, methodName, paramCount)]
			return found
		}
		return false
	}
	seen := make(map[int32]bool, 16)
	q := append([]int32(nil), g.parents[id]...)
	for len(q) > 0 {
		u := q[0]
		q = q[1:]
		if seen[u] {
			continue
		}
		seen[u] = true
		if _, found := g.methods[hashMethodSig(u, methodName, paramCount)]; found {
			return true
		}
		q = append(q, g.parents[u]...)
	}
	return false
}

func descToDotted(desc string) string {
	if len(desc) >= 2 && desc[0] == 'L' && desc[len(desc)-1] == ';' {
		return strings.ReplaceAll(desc[1:len(desc)-1], "/", ".")
	}
	return desc
}

func dottedToDesc(dotted string) string {
	if strings.HasPrefix(dotted, "L") && strings.HasSuffix(dotted, ";") {
		return dotted
	}
	return "L" + strings.ReplaceAll(dotted, ".", "/") + ";"
}
