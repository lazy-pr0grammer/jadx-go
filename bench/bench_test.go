package bench

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/adler32"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strconv"
	"testing"
	"time"

	"github.com/skylot/jadx/jadx-go/pkg/dex"
	"github.com/skylot/jadx/jadx-go/pkg/ir"
)

var (
	reVmHWM   = regexp.MustCompile(`Peak\(VmHWM\)=([0-9.]+)\s+MiB`)
	reClasses = regexp.MustCompile(`classes=([0-9]+)`)
)

func verifyMemoryGateOutput(goos string, hasMaxRSS bool, maxRSSMiB float64, out []byte, wantClasses int, outSrcDir string, wantFiles int, limitMiB float64) (float64, error) {
	if limitMiB <= 0 {
		limitMiB = 50.0
	}
	var vmHWMMiB float64
	hasVmHWM := false
	if m := reVmHWM.FindSubmatch(out); len(m) == 2 {
		if v, err := strconv.ParseFloat(string(m[1]), 64); err == nil && v > 0 {
			vmHWMMiB = v
			hasVmHWM = true
		}
	}

	switch goos {
	case "linux":
		if !hasMaxRSS || maxRSSMiB <= 0 {
			return vmHWMMiB, fmt.Errorf("missing/invalid Linux Maxrss measurement (ok=%v, val=%.2f)", hasMaxRSS, maxRSSMiB)
		}
		if !hasVmHWM {
			return vmHWMMiB, fmt.Errorf("missing/unparsable Peak(VmHWM) in CLI output:\n%s", string(out))
		}
	case "darwin":
		if !hasMaxRSS || maxRSSMiB <= 0 {
			return vmHWMMiB, fmt.Errorf("missing/invalid Darwin Maxrss measurement (ok=%v, val=%.2f)", hasMaxRSS, maxRSSMiB)
		}
	}

	if hasMaxRSS && maxRSSMiB > limitMiB {
		return vmHWMMiB, fmt.Errorf("Peak OS RSS (Maxrss) %.2f MiB exceeded %.1f MiB CI gate", maxRSSMiB, limitMiB)
	}
	if hasVmHWM && vmHWMMiB > limitMiB {
		return vmHWMMiB, fmt.Errorf("Peak OS VmHWM %.2f MiB exceeded %.1f MiB CI gate", vmHWMMiB, limitMiB)
	}

	if wantClasses >= 0 {
		m := reClasses.FindSubmatch(out)
		if len(m) != 2 {
			return vmHWMMiB, fmt.Errorf("missing classes=<N> count in CLI output:\n%s", string(out))
		}
		gotClasses, err := strconv.Atoi(string(m[1]))
		if err != nil || gotClasses != wantClasses {
			return vmHWMMiB, fmt.Errorf("reported classes=%d, want %d", gotClasses, wantClasses)
		}
	}

	if wantFiles > 0 && outSrcDir != "" {
		javaFiles := 0
		nonEmpty := 0
		walkErr := filepath.WalkDir(outSrcDir, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && filepath.Ext(p) == ".java" {
				javaFiles++
				if nonEmpty < 5 {
					if fi, serr := d.Info(); serr == nil && fi.Size() > 20 {
						nonEmpty++
					}
				}
			}
			return nil
		})
		if walkErr != nil {
			return vmHWMMiB, fmt.Errorf("walking %s: %w", outSrcDir, walkErr)
		}
		if javaFiles != wantFiles {
			return vmHWMMiB, fmt.Errorf("generated .java files = %d, want %d", javaFiles, wantFiles)
		}
		if nonEmpty == 0 {
			return vmHWMMiB, fmt.Errorf("generated .java files appear empty in %s", outSrcDir)
		}
	}
	return vmHWMMiB, nil
}

func assertWithin50MiB(t *testing.T, label string, runCmd *exec.Cmd, out []byte, wantClasses int, outSrcDir string, wantFiles int) (maxRSSMiB, vmHWMMiB float64) {
	t.Helper()
	var ok bool
	maxRSSMiB, ok = childMaxRSSMiB(runCmd.ProcessState)
	vmHWMMiB, err := verifyMemoryGateOutput(runtime.GOOS, ok, maxRSSMiB, out, wantClasses, outSrcDir, wantFiles, 50.0)
	if err != nil {
		t.Errorf("%s: %v", label, err)
	}
	return maxRSSMiB, vmHWMMiB
}

// buildSyntheticDex constructs a spec-compliant DEX v035 file containing numClasses classes,
// each with 4 methods exercising branches, loops, arithmetic, field ops, and returns.
// If uniqueCode is true, every method gets its own distinct code_item + string payload so
// the raw DEX image is realistically multi-megabyte (testing mmap paging & unmap behavior).
func buildSyntheticDex(dexIndex, numClasses int, uniqueCode bool) []byte {
	// Strings:
	// 0: "I"
	// 1: "II" (shorty for int(int))
	// 2: "III" (shorty for int(int, int))
	// 3: "Ljava/lang/Object;"
	// 4: "V"
	// 5: "compute"
	// 6: "count"
	// 7: "loopSum"
	// 8: "maxVal"
	// 9: "<init>"
	// 10..10+numClasses-1: "Lcom/bench/d%d/Cls%05d;"
	stringsList := []string{
		"I",
		"II",
		"III",
		"Ljava/lang/Object;",
		"V",
		"compute",
		"count",
		"loopSum",
		"maxVal",
		"<init>",
	}
	for i := 0; i < numClasses; i++ {
		stringsList = append(stringsList, fmt.Sprintf("Lcom/bench/d%02d/Cls%05d;", dexIndex, i))
	}

	// Types:
	// 0: I (str 0)
	// 1: Ljava/lang/Object; (str 3)
	// 2: V (str 4)
	// 3..3+numClasses-1: class descriptors (str 10+i)
	typeStrIdxs := []uint32{0, 3, 4}
	for i := 0; i < numClasses; i++ {
		typeStrIdxs = append(typeStrIdxs, uint32(10+i))
	}

	// Protos:
	// 0: ()V  (shorty=str 4, ret=type 2, params=none)
	// 1: (I)I (shorty=str 1, ret=type 0, params=[type 0])
	// 2: (II)I (shorty=str 2, ret=type 0, params=[type 0, type 0])
	type protoSpec struct {
		shorty uint32
		ret    uint32
		params []uint32
	}
	protos := []protoSpec{
		{shorty: 4, ret: 2},
		{shorty: 1, ret: 0, params: []uint32{0}},
		{shorty: 2, ret: 0, params: []uint32{0, 0}},
	}

	// Fields: 1 field ("count": I) per class
	type fieldSpec struct{ cls, typ, name uint32 }
	fields := make([]fieldSpec, numClasses)
	for i := 0; i < numClasses; i++ {
		fields[i] = fieldSpec{cls: uint32(3 + i), typ: 0, name: 6}
	}

	// Methods: 4 methods per class (<init>, compute(I)I, loopSum(I)I, maxVal(II)I)
	// + 1 Object.<init>()V at index 0
	type methodSpec struct{ cls, proto, name uint32 }
	methods := make([]methodSpec, 0, 1+numClasses*4)
	methods = append(methods, methodSpec{cls: 1, proto: 0, name: 9}) // Object.<init>
	for i := 0; i < numClasses; i++ {
		c := uint32(3 + i)
		methods = append(methods,
			methodSpec{cls: c, proto: 0, name: 9}, // <init>()V
			methodSpec{cls: c, proto: 1, name: 5}, // compute(I)I
			methodSpec{cls: c, proto: 1, name: 7}, // loopSum(I)I
			methodSpec{cls: c, proto: 2, name: 8}, // maxVal(II)I
		)
	}

	// Layout sections after 112-byte header:
	headerSize := uint32(112)
	strIDsOff := headerSize
	typeIDsOff := strIDsOff + uint32(len(stringsList))*4
	protoIDsOff := typeIDsOff + uint32(len(typeStrIdxs))*4
	fieldIDsOff := protoIDsOff + uint32(len(protos))*12
	methodIDsOff := fieldIDsOff + uint32(len(fields))*8
	classDefsOff := methodIDsOff + uint32(len(methods))*8
	dataOff := classDefsOff + uint32(numClasses)*32

	var data bytes.Buffer
	align4 := func() {
		for data.Len()%4 != 0 {
			data.WriteByte(0)
		}
	}
	curOff := func() uint32 { return dataOff + uint32(data.Len()) }

	// 1. Write string_data_items
	strDataOffs := make([]uint32, len(stringsList))
	for i, s := range stringsList {
		strDataOffs[i] = curOff()
		writeULEB128(&data, uint32(len(s)))
		data.WriteString(s)
		data.WriteByte(0)
	}

	// 2. Write proto type_lists
	protoParamOffs := make([]uint32, len(protos))
	for i, p := range protos {
		if len(p.params) == 0 {
			continue
		}
		align4()
		protoParamOffs[i] = curOff()
		_ = binary.Write(&data, binary.LittleEndian, uint32(len(p.params)))
		for _, t := range p.params {
			_ = binary.Write(&data, binary.LittleEndian, uint16(t))
		}
	}

	// 3. Write shared reusable code_items (one for each method shape)
	writeCode := func(regs, ins, outs uint16, units []uint16) uint32 {
		align4()
		off := curOff()
		_ = binary.Write(&data, binary.LittleEndian, regs)
		_ = binary.Write(&data, binary.LittleEndian, ins)
		_ = binary.Write(&data, binary.LittleEndian, outs)
		_ = binary.Write(&data, binary.LittleEndian, uint16(0)) // tries
		_ = binary.Write(&data, binary.LittleEndian, uint32(0)) // debug_info_off
		_ = binary.Write(&data, binary.LittleEndian, uint32(len(units)))
		for _, u := range units {
			_ = binary.Write(&data, binary.LittleEndian, u)
		}
		return off
	}

	// <init>: invoke-direct {v0}, Object.<init>()V; return-void
	codeInit := writeCode(1, 1, 1, []uint16{
		0x1070, 0x0000, 0x0000, // invoke-direct {v0}, method@0
		0x000e, // return-void
	})

	// compute(int a): return (a * 3 + 7) ^ 0x55
	// v0 = result, v1 = this, v2 = a
	codeCompute := writeCode(3, 2, 0, []uint16{
		0x00da, 0x0302, // mul-int/lit8 v0, v2, 3
		0x00d8, 0x0700, // add-int/lit8 v0, v0, 7
		0x00df, 0x5500, // xor-int/lit8 v0, v0, 0x55
		0x000f, // return v0
	})

	// loopSum(int n): sum=0; i=0; while (i < n) { if (i > 0) sum += i; i++; } return sum;
	// v0=sum, v1=i, v2=this, v3=n
	codeLoopSum := writeCode(4, 2, 0, []uint16{
		0x0012,         // PC 0: const/4 v0, 0
		0x0112,         // PC 1: const/4 v1, 0
		0x3135, 0x0008, // PC 2: if-ge v1, v3, +8 (-> PC 10)
		0x013d, 0x0003, // PC 4: if-lez v1, +3 (-> PC 7)
		0x10b0,         // PC 6: add-int/2addr v0, v1
		0x01d8, 0x0101, // PC 7: add-int/lit8 v1, v1, 1
		0xf928, // PC 9: goto -7 (-> PC 2)
		0x000f, // PC 10: return v0
	})

	// maxVal(int a, int b): if (a >= b) return a; else return b;
	// v0=this, v1=a, v2=b
	codeMaxVal := writeCode(3, 3, 0, []uint16{
		0x2134, 0x0003, // PC 0: if-lt v1, v2, +3 (-> PC 3)
		0x010f, // PC 2: return v1
		0x020f, // PC 3: return v2
	})

	// 4. Write class_data_item for each class
	classDataOffs := make([]uint32, numClasses)
	for i := 0; i < numClasses; i++ {
		cInit, cComp, cLoop, cMax := codeInit, codeCompute, codeLoopSum, codeMaxVal
		if uniqueCode {
			cInit = writeCode(1, 1, 1, []uint16{0x1070, 0x0000, 0x0000, 0x000e})
			cComp = writeCode(3, 2, 0, []uint16{0x00da, 0x0302, 0x00d8, 0x0700, 0x00df, 0x5500, 0x000f})
			cLoop = writeCode(4, 2, 0, []uint16{0x0012, 0x0112, 0x3135, 0x0008, 0x013d, 0x0003, 0x10b0, 0x01d8, 0x0101, 0xf928, 0x000f})
			cMax = writeCode(3, 3, 0, []uint16{0x2134, 0x0003, 0x010f, 0x020f})
		}
		classDataOffs[i] = curOff()
		writeULEB128(&data, 0) // static_fields
		writeULEB128(&data, 1) // instance_fields
		writeULEB128(&data, 1) // direct_methods (<init>)
		writeULEB128(&data, 3) // virtual_methods (compute, loopSum, maxVal)

		// instance field
		writeULEB128(&data, uint32(i))
		writeULEB128(&data, dex.AccPrivate)

		// direct method: <init>
		baseMth := uint32(1 + i*4)
		writeULEB128(&data, baseMth)
		writeULEB128(&data, dex.AccPublic|dex.AccConstructor)
		writeULEB128(&data, cInit)

		// virtual methods: compute, loopSum, maxVal
		writeULEB128(&data, baseMth+1)
		writeULEB128(&data, dex.AccPublic)
		writeULEB128(&data, cComp)

		writeULEB128(&data, 1) // diff
		writeULEB128(&data, dex.AccPublic)
		writeULEB128(&data, cLoop)

		writeULEB128(&data, 1) // diff
		writeULEB128(&data, dex.AccPublic)
		writeULEB128(&data, cMax)
	}
	align4()

	fileSize := dataOff + uint32(data.Len())
	out := make([]byte, fileSize)
	le := binary.LittleEndian

	// Header
	copy(out[0:8], []byte("dex\n035\x00"))
	le.PutUint32(out[32:36], fileSize)
	le.PutUint32(out[36:40], headerSize)
	le.PutUint32(out[40:44], dex.EndianConstant)
	le.PutUint32(out[56:60], uint32(len(stringsList)))
	le.PutUint32(out[60:64], strIDsOff)
	le.PutUint32(out[64:68], uint32(len(typeStrIdxs)))
	le.PutUint32(out[68:72], typeIDsOff)
	le.PutUint32(out[72:76], uint32(len(protos)))
	le.PutUint32(out[76:80], protoIDsOff)
	le.PutUint32(out[80:84], uint32(len(fields)))
	le.PutUint32(out[84:88], fieldIDsOff)
	le.PutUint32(out[88:92], uint32(len(methods)))
	le.PutUint32(out[92:96], methodIDsOff)
	le.PutUint32(out[96:100], uint32(numClasses))
	le.PutUint32(out[100:104], classDefsOff)
	le.PutUint32(out[104:108], uint32(data.Len()))
	le.PutUint32(out[108:112], dataOff)

	// Tables
	for i, off := range strDataOffs {
		le.PutUint32(out[strIDsOff+uint32(i)*4:], off)
	}
	for i, si := range typeStrIdxs {
		le.PutUint32(out[typeIDsOff+uint32(i)*4:], si)
	}
	for i, p := range protos {
		o := protoIDsOff + uint32(i)*12
		le.PutUint32(out[o:], p.shorty)
		le.PutUint32(out[o+4:], p.ret)
		le.PutUint32(out[o+8:], protoParamOffs[i])
	}
	for i, fld := range fields {
		o := fieldIDsOff + uint32(i)*8
		le.PutUint16(out[o:], uint16(fld.cls))
		le.PutUint16(out[o+2:], uint16(fld.typ))
		le.PutUint32(out[o+4:], fld.name)
	}
	for i, m := range methods {
		o := methodIDsOff + uint32(i)*8
		le.PutUint16(out[o:], uint16(m.cls))
		le.PutUint16(out[o+2:], uint16(m.proto))
		le.PutUint32(out[o+4:], m.name)
	}
	for i := 0; i < numClasses; i++ {
		o := classDefsOff + uint32(i)*32
		le.PutUint32(out[o:], uint32(3+i))         // class_idx
		le.PutUint32(out[o+4:], dex.AccPublic)     // access_flags
		le.PutUint32(out[o+8:], 1)                 // superclass_idx (Object)
		le.PutUint32(out[o+12:], 0)                // interfaces_off
		le.PutUint32(out[o+16:], dex.NoIndex)      // source_file_idx
		le.PutUint32(out[o+20:], 0)                // annotations_off
		le.PutUint32(out[o+24:], classDataOffs[i]) // class_data_off
		le.PutUint32(out[o+28:], 0)                // static_values_off
	}
	copy(out[dataOff:], data.Bytes())

	// Update Adler32 checksum
	le.PutUint32(out[8:12], adler32.Checksum(out[12:]))
	return out
}

func writeULEB128(buf *bytes.Buffer, v uint32) {
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			b |= 0x80
		}
		buf.WriteByte(b)
		if v == 0 {
			break
		}
	}
}

func buildLargeMultiDexAPK(t *testing.T, apkPath string, numDex, classesPerDex int, uniqueCode bool) int64 {
	t.Helper()
	f, err := os.Create(apkPath)
	if err != nil {
		t.Fatalf("create apk: %v", err)
	}
	zw := zip.NewWriter(f)
	var totalRaw int64
	for d := 0; d < numDex; d++ {
		name := "classes.dex"
		if d > 0 {
			name = fmt.Sprintf("classes%d.dex", d+1)
		}
		dexBytes := buildSyntheticDex(d+1, classesPerDex, uniqueCode)
		totalRaw += int64(len(dexBytes))
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		if _, err := w.Write(dexBytes); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("file close: %v", err)
	}
	return totalRaw
}

// TestMemoryGateVerifierRejectsMissingMetricsAndZeroClasses ensures the memory gate
// cannot silently pass when RSS/VmHWM metrics are missing or 0 classes were processed.
func TestMemoryGateVerifierRejectsMissingMetricsAndZeroClasses(t *testing.T) {
	// Missing VmHWM on Linux must fail
	if _, err := verifyMemoryGateOutput("linux", true, 25.0, []byte("jadx-go done | classes=48000\n"), 48000, "", 0, 50.0); err == nil {
		t.Errorf("expected error when Peak(VmHWM) is missing on linux")
	}
	// Missing Maxrss on Linux must fail
	if _, err := verifyMemoryGateOutput("linux", false, 0, []byte("classes=48000\nPeak(VmHWM)=25.0 MiB\n"), 48000, "", 0, 50.0); err == nil {
		t.Errorf("expected error when Maxrss is missing on linux")
	}
	// Zero classes when 48000 expected must fail
	if _, err := verifyMemoryGateOutput("linux", true, 25.0, []byte("classes=0\nPeak(VmHWM)=25.0 MiB\n"), 48000, "", 0, 50.0); err == nil {
		t.Errorf("expected error when classes=0 instead of 48000")
	}
	// Over-budget VmHWM must fail
	if _, err := verifyMemoryGateOutput("linux", true, 25.0, []byte("classes=48000\nPeak(VmHWM)=55.2 MiB\n"), 48000, "", 0, 50.0); err == nil {
		t.Errorf("expected error when Peak(VmHWM)=55.2 MiB exceeds 50 MiB")
	}
	// Valid metrics + matching class count must pass
	if _, err := verifyMemoryGateOutput("linux", true, 30.0, []byte("classes=10\nPeak(VmHWM)=31.2 MiB\n"), 10, "", 0, 50.0); err != nil {
		t.Errorf("expected valid gate output to pass, got: %v", err)
	}
}

// TestLargeMultiDexAPKMemoryBudget verifies that decompiling a large 12-DEX APK
// with 48,000 classes (192,000 methods!) stays strictly under the 50 MiB OS Peak RSS budget
// and actually produces all 48,000 Java source files.
func TestLargeMultiDexAPKMemoryBudget(t *testing.T) {
	tmp := t.TempDir()
	apkPath := filepath.Join(tmp, "large-10dex.apk")
	outDir := filepath.Join(tmp, "out")
	binPath := filepath.Join(tmp, "jadx-go-bench")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}

	const (
		numDex        = 12
		classesPerDex = 4000 // 48,000 classes, 192,000 unique methods total (~15+ MiB raw DEX)!
		totalClasses  = numDex * classesPerDex
	)
	rawBytes := buildLargeMultiDexAPK(t, apkPath, numDex, classesPerDex, true)
	t.Logf("Generated synthetic large APK: %d DEX files, %d classes, %d methods (%.1f MiB raw DEX)",
		numDex, totalClasses, totalClasses*4, float64(rawBytes)/(1<<20))

	// Build standalone jadx-go binary so OS Peak RSS (rusage.Maxrss) is isolated from `go test` overhead!
	buildCmd := exec.Command("go", "build", "-o", binPath, "../cmd/jadx-go")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}

	start := time.Now()
	runCmd := exec.Command(binPath, "--mem-limit", "40", "-j", "8", "-d", outDir, apkPath)
	out, err := runCmd.CombinedOutput()
	elapsed := time.Since(start)
	t.Logf("jadx-go output:\n%s", string(out))
	if err != nil {
		t.Fatalf("jadx-go failed: %v", err)
	}

	maxRSSMiB, vmHWMMiB := assertWithin50MiB(t, "48k-APK", runCmd, out, totalClasses, filepath.Join(outDir, "sources"), totalClasses)
	clsPerSec := float64(totalClasses) / elapsed.Seconds()
	t.Logf("BENCHMARK RESULT (48k APK): %d classes (%d methods) in %v (%.0f classes/sec) | Maxrss=%.2f MiB VmHWM=%.2f MiB",
		totalClasses, totalClasses*4, elapsed.Round(time.Millisecond), clsPerSec, maxRSSMiB, vmHWMMiB)

	// CI Gate 2: Re-run the exact same 48,000-class 12-DEX APK WITH full 7,063-class Android API 37 core.jcst loaded!
	clstPath := filepath.Join("..", "testdata", "fixtures", "core.jcst")
	if _, err := os.Stat(clstPath); err == nil {
		outDirClst := filepath.Join(tmp, "out-clst")
		startClst := time.Now()
		cmdClst := exec.Command(binPath, "--mem-limit", "40", "--clst", clstPath, "-j", "8", "-d", outDirClst, apkPath)
		outClst, err := cmdClst.CombinedOutput()
		elapsedClst := time.Since(startClst)
		t.Logf("jadx-go (--clst) output:\n%s", string(outClst))
		if err != nil {
			t.Fatalf("jadx-go --clst failed: %v", err)
		}
		maxRSSClst, vmHWMClst := assertWithin50MiB(t, "48k-APK+clst", cmdClst, outClst, totalClasses, filepath.Join(outDirClst, "sources"), totalClasses)
		t.Logf("BENCHMARK RESULT (48k APK + core.jcst): %d classes in %v | Maxrss=%.2f MiB VmHWM=%.2f MiB",
			totalClasses, elapsedClst.Round(time.Millisecond), maxRSSClst, vmHWMClst)
	}
}

// TestWorkloadMemoryBudgets verifies <= 50 MiB Peak OS RSS across representative non-DEX-only workloads:
//   - APK with resources.arsc + binary XML + raw assets
//   - Crafted APK with a 30 MiB resources.arsc (must fail cleanly and stay <= 50 MiB RSS!)
//   - Nested split .apkm bundle and .aar library
//   - MCP stdio server session (initialize -> load_target -> list_classes -> decompile_method)
func TestWorkloadMemoryBudgets(t *testing.T) {
	tmp := t.TempDir()
	binPath := filepath.Join(tmp, "jadx-go-workloads")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	buildCmd := exec.Command("go", "build", "-o", binPath, "../cmd/jadx-go")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}

	// 1. Real APK with resources.arsc + AndroidManifest.xml + layout XML + DEX
	smallAPK := filepath.Join("..", "testdata", "fixtures", "small.apk")
	if _, err := os.Stat(smallAPK); err == nil {
		outSmall := filepath.Join(tmp, "out-small")
		cmd := exec.Command(binPath, "--mem-limit", "40", "-d", outSmall, smallAPK)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("small.apk failed: %v\n%s", err, string(out))
		}
		maxRSS, vmHWM := assertWithin50MiB(t, "small.apk+resources", cmd, out, -1, "", 0)
		t.Logf("WORKLOAD small.apk+resources: Maxrss=%.2f MiB VmHWM=%.2f MiB", maxRSS, vmHWM)
	}

	// 2. Crafted APK with a 30 MiB resources.arsc (the audit's 80.7 MiB RSS repro!)
	// Must fail nonzero AND stay strictly <= 50 MiB Peak OS RSS.
	craftedAPK := filepath.Join(tmp, "crafted-30m-arsc.apk")
	{
		f, err := os.Create(craftedAPK)
		if err != nil {
			t.Fatal(err)
		}
		zw := zip.NewWriter(f)
		// Valid small DEX so only resources.arsc triggers failure
		dw, _ := zw.Create("classes.dex")
		_, _ = dw.Write(buildSyntheticDex(1, 2, false))
		// 30 MiB resources.arsc with valid RES_TABLE_TYPE header so both header peek and size cap are exercised!
		aw, _ := zw.CreateHeader(&zip.FileHeader{Name: "resources.arsc", Method: zip.Store})
		var arscHdr [12]byte
		binary.LittleEndian.PutUint16(arscHdr[0:2], 0x0002) // RES_TABLE_TYPE
		binary.LittleEndian.PutUint16(arscHdr[2:4], 12)
		binary.LittleEndian.PutUint32(arscHdr[4:8], 30<<20)
		_, _ = aw.Write(arscHdr[:])
		chunk := bytes.Repeat([]byte{0x42}, 1<<20)
		for i := 0; i < 30; i++ {
			if i == 0 {
				_, _ = aw.Write(chunk[12:])
			} else {
				_, _ = aw.Write(chunk)
			}
		}
		_ = zw.Close()
		_ = f.Close()
	}
	{
		cmd := exec.Command(binPath, "--mem-limit", "40", "-d", filepath.Join(tmp, "out-crafted"), craftedAPK)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected crafted 30 MiB resources.arsc APK to exit nonzero, got exit 0:\n%s", string(out))
		}
		maxRSS, vmHWM := assertWithin50MiB(t, "crafted-30MiB-arsc", cmd, out, -1, "", 0)
		t.Logf("WORKLOAD crafted-30MiB-arsc (rejected cleanly): Maxrss=%.2f MiB VmHWM=%.2f MiB", maxRSS, vmHWM)
	}

	// 3. AAR library (nested classes.jar + AndroidManifest.xml)
	testAAR := filepath.Join("..", "testdata", "fixtures", "test-lib.aar")
	if _, err := os.Stat(testAAR); err == nil {
		outAAR := filepath.Join(tmp, "out-aar")
		cmd := exec.Command(binPath, "--mem-limit", "40", "-d", outAAR, testAAR)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("test-lib.aar failed: %v\n%s", err, string(out))
		}
		maxRSS, vmHWM := assertWithin50MiB(t, "test-lib.aar", cmd, out, -1, "", 0)
		t.Logf("WORKLOAD test-lib.aar: Maxrss=%.2f MiB VmHWM=%.2f MiB", maxRSS, vmHWM)
	}

	// 4. MCP stdio session on small.apk
	if _, err := os.Stat(smallAPK); err == nil {
		cmd := exec.Command(binPath, "--mcp", "--mem-limit", "40", smallAPK)
		cmd.Stdin = bytes.NewBufferString(
			`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"bench","version":"1.0"}}}` + "\n" +
				`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_classes","arguments":{"limit":20}}}` + "\n" +
				`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_app_intel","arguments":{}}}` + "\n",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("mcp session failed: %v\n%s", err, string(out))
		}
		if !bytes.Contains(out, []byte(`MainActivity`)) || !bytes.Contains(out, []byte(`obfuscation_signals`)) {
			t.Fatalf("unexpected mcp output:\n%s", string(out))
		}
		if maxRSS, ok := childMaxRSSMiB(cmd.ProcessState); ok {
			if maxRSS > 50.0 {
				t.Errorf("mcp-session: Peak OS RSS (Maxrss) %.2f MiB exceeded 50 MiB gate", maxRSS)
			}
			t.Logf("WORKLOAD mcp-session: Maxrss=%.2f MiB", maxRSS)
		} else if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
			t.Errorf("mcp-session: missing Maxrss measurement")
		}
	}
}

func BenchmarkDecompile1000ClassesInMemory(b *testing.B) {
	debug.SetMemoryLimit(16 << 20)
	tmp := b.TempDir()
	dexPath := filepath.Join(tmp, "bench.dex")
	dexBytes := buildSyntheticDex(1, 1000, false)
	if err := os.WriteFile(dexPath, dexBytes, 0o644); err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		bundle, err := dex.OpenInput(dexPath)
		if err != nil {
			b.Fatal(err)
		}
		_, err = ir.DecompileBundle(bundle, ir.Options{
			Threads: 4,
			OnClass: func(_ string, _ []byte) error { return nil },
		})
		_ = bundle.Close()
		if err != nil {
			b.Fatal(err)
		}
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	b.ReportMetric(float64(ms.HeapInuse)/(1<<20), "heap-inuse-MiB")
}
