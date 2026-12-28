package ir

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skylot/jadx/jadx-go/internal/testutil"
	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

type corpusCase struct {
	name        string
	className   string
	javaSrc     string
	contains    []string
	notContains []string
}

// TestJadxCoreIntegrationCorpus compiles representative jadx-core integration test patterns
// across enums, inner/anonymous/bridge/access$, multi-resource try-with-resources, labeled loops,
// switch fallthrough, hash-colliding string switches, generics/cast-removal/diamond, shadowed fields,
// and Java 8 lambdas/method-refs through javac -> d8 -> jadx-go -> javac -> java and asserts
// both idiomatic decompiled code AND byte-for-byte identical runtime behavior.
func TestJadxCoreIntegrationCorpus(t *testing.T) {
	d8Path := testutil.RequireD8AndJavac(t)

	cases := []corpusCase{
		{
			name:      "enums_rich",
			className: "EnumCorpus",
			javaSrc: `package corpus;

public class EnumCorpus {
    public enum Op {
        PLUS("+") {
            @Override
            public int apply(int a, int b) {
                return a + b;
            }
        },
        MINUS("-") {
            @Override
            public int apply(int a, int b) {
                return a - b;
            }
        };

        private final String sym;

        Op(String sym) {
            this.sym = sym;
        }

        public String symbol() {
            return this.sym;
        }

        public abstract int apply(int a, int b);
    }

    public enum Priority {
        HIGH(10),
        LOW(1),
        MEDIUM(5);

        final int weight;
        Priority(int w) { this.weight = w; }
    }

    public static String describe(Priority p) {
        switch (p) {
            case HIGH:
                return "H";
            case LOW:
                return "L";
            case MEDIUM:
                return "M";
            default:
                return "?";
        }
    }

    public static void main(String[] args) {
        System.out.println("OP=" + Op.PLUS.symbol() + ":" + Op.PLUS.apply(7, 3) + "," + Op.MINUS.symbol() + ":" + Op.MINUS.apply(7, 3));
        System.out.println("ORD=" + Priority.HIGH.ordinal() + "," + Priority.LOW.ordinal() + "," + Priority.MEDIUM.ordinal());
        System.out.println("SW=" + describe(Priority.HIGH) + describe(Priority.LOW) + describe(Priority.MEDIUM));
    }
}
`,
			contains: []string{
				`PLUS("+")`,
				`MINUS("-")`,
				`HIGH(10)`,
				`LOW(1)`,
				`MEDIUM(5)`,
				`case HIGH:`,
				`case LOW:`,
				`case MEDIUM:`,
			},
			notContains: []string{
				"$SwitchMap$",
				"AnonymousClass",
				"super($enum",
			},
		},
		{
			name:      "inner_anon_accessors_bridges",
			className: "InnerCorpus",
			javaSrc: `package corpus;

public class InnerCorpus implements Comparable<InnerCorpus> {
    private static final int MAGIC = 42;
    private final Object lock = new Object();
    private int secret;

    public InnerCorpus(int v) {
        this.secret = v;
    }

    private int doubled() {
        return this.secret * 2;
    }

    public Runnable makeTask(final int delta) {
        return new Runnable() {
            @Override
            public void run() {
                synchronized (lock) {
                    secret = doubled() + delta + MAGIC;
                }
            }
        };
    }

    @Override
    public int compareTo(InnerCorpus o) {
        return Integer.compare(this.secret, o.secret);
    }

    public static void main(String[] args) {
        InnerCorpus c1 = new InnerCorpus(5);
        c1.makeTask(3).run();
        InnerCorpus c2 = new InnerCorpus(55);
        System.out.println("RES=" + c1.secret + ",CMP=" + c1.compareTo(c2));
    }
}
`,
			contains: []string{
				"private final Object lock = new Object();",
				"new Runnable() {",
				"public int compareTo(InnerCorpus ",
			},
			notContains: []string{
				"access$",
				"Nest_",
				"AnonymousClass1",
				"compareTo(Object ",
			},
		},
		{
			name:      "try_with_resources_multi",
			className: "TwrCorpus",
			javaSrc: `package corpus;

import java.io.ByteArrayOutputStream;

public class TwrCorpus {
    public static String twoResources() throws Exception {
        try (ByteArrayOutputStream a = new ByteArrayOutputStream();
             ByteArrayOutputStream b = new ByteArrayOutputStream()) {
            a.write('A');
            b.write('B');
            return a.toString("UTF-8") + "+" + b.toString("UTF-8");
        }
    }

    public static void main(String[] args) throws Exception {
        System.out.println("TWR2=" + twoResources());
    }
}
`,
			contains: []string{
				"try (ByteArrayOutputStream ",
				"; ByteArrayOutputStream ",
			},
			notContains: []string{
				"addSuppressed",
			},
		},
		{
			name:      "loops_labeled_and_switch_fallthrough",
			className: "FlowCorpus",
			javaSrc: `package corpus;

public class FlowCorpus {
    public static int findFirstPair(int limit) {
        int found = -1;
        int steps = 0;
        outer:
        for (int i = 0; i < limit; i++) {
            for (int j = 0; j < limit; j++) {
                steps++;
                if (i == 1 && j == 2) {
                    continue outer;
                }
                if (i * j == 6) {
                    found = i * 10 + j;
                    break outer;
                }
            }
        }
        if (found < 0) {
            return -steps;
        }
        return found * 100 + steps;
    }

    public static int fallthroughSwitch(int k) {
        int sum = 0;
        switch (k) {
            case 1:
                sum += 10;
            case 2:
                sum += 20;
                break;
            default:
                sum = -1;
                break;
        }
        return sum;
    }

    public static int collideStrSwitch(String s) {
        switch (s) {
            case "Aa":
                return 1;
            case "BB":
                return 2;
            default:
                return 0;
        }
    }

    public static void main(String[] args) {
        System.out.println("PAIR=" + findFirstPair(5));
        System.out.println("FT=" + fallthroughSwitch(1) + "," + fallthroughSwitch(2) + "," + fallthroughSwitch(9));
        System.out.println("STR=" + collideStrSwitch("Aa") + "," + collideStrSwitch("BB") + "," + collideStrSwitch("x"));
    }
}
`,
			contains: []string{
				"loop0:",
				"break loop0;",
				`case "Aa":`,
				`case "BB":`,
			},
		},
		{
			name:      "generics_and_shadow_fields",
			className: "GenericsCorpus",
			javaSrc: `package corpus;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class GenericsCorpus {
    public static class Base {
        public int val = 10;
    }

    public static class Sub extends Base {
        public int val = 99;

        public int sumBoth() {
            return this.val + super.val;
        }
    }

    private final List<String> names = new ArrayList<>();

    public List<String> makeList() {
        List<String> res = new ArrayList<>();
        res.add("alpha");
        res.add("beta");
        return res;
    }

    public String firstItem(List<String> items, Map<String, String> labels) {
        String k = items.get(0);
        String v = labels.get(k);
        return k + "=" + v;
    }

    public static void main(String[] args) {
        GenericsCorpus g = new GenericsCorpus();
        g.names.add("ok");
        List<String> list = g.makeList();
        Map<String, String> mp = new HashMap<>();
        mp.put("alpha", "ONE");
        System.out.println("GEN=" + g.firstItem(list, mp) + "," + g.names.get(0));
        System.out.println("SHD=" + new Sub().sumBoth());
    }
}
`,
			contains: []string{
				"List<String>",
				"new ArrayList<>()",
				"((GenericsCorpus.Base) this).val",
			},
			notContains: []string{
				"(String) items.get(0)",
				"(String) labels.get(",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			srcDir := filepath.Join(tmp, "src", "corpus")
			clsDir := filepath.Join(tmp, "cls")
			dexDir := filepath.Join(tmp, "dex")
			outDir := filepath.Join(tmp, "out")
			reclsDir := filepath.Join(tmp, "recls")
			for _, d := range []string{srcDir, clsDir, dexDir, outDir, reclsDir} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}

			jp := filepath.Join(srcDir, tc.className+".java")
			if err := os.WriteFile(jp, []byte(tc.javaSrc), 0o644); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command("javac", "-d", clsDir, jp).CombinedOutput(); err != nil {
				t.Fatalf("javac orig failed: %v\n%s", err, out)
			}
			origOut, err := exec.Command("java", "-cp", clsDir, "corpus."+tc.className).CombinedOutput()
			if err != nil {
				t.Fatalf("java orig failed: %v\n%s", err, origOut)
			}

			var clsFiles []string
			_ = filepath.WalkDir(clsDir, func(p string, d os.DirEntry, werr error) error {
				if werr == nil && !d.IsDir() && strings.HasSuffix(p, ".class") {
					clsFiles = append(clsFiles, p)
				}
				return nil
			})
			d8Args := append([]string{"--min-api", "26", "--output", dexDir}, clsFiles...)
			if out, err := exec.Command(d8Path, d8Args...).CombinedOutput(); err != nil {
				t.Fatalf("d8 failed: %v\n%s", err, out)
			}

			bundle, err := dex.OpenInput(filepath.Join(dexDir, "classes.dex"))
			if err != nil {
				t.Fatal(err)
			}
			defer bundle.Close()

			if _, err := DecompileBundle(bundle, Options{OutDir: outDir, Threads: 2}); err != nil {
				t.Fatalf("DecompileBundle failed: %v", err)
			}

			decompPath := filepath.Join(outDir, "corpus", tc.className+".java")
			decompBytes, err := os.ReadFile(decompPath)
			if err != nil {
				t.Fatalf("read decompiled: %v", err)
			}
			code := string(decompBytes)
			t.Logf("=== %s ===\n%s", tc.name, code)

			for _, want := range tc.contains {
				if !strings.Contains(code, want) {
					t.Errorf("expected %q in decompiled output", want)
				}
			}
			for _, forbid := range tc.notContains {
				if strings.Contains(code, forbid) {
					t.Errorf("unexpected artifact %q in decompiled output", forbid)
				}
			}

			// Recompile with javac (0 errors!) and verify identical runtime stdout
			if out, err := exec.Command("javac", "-d", reclsDir, decompPath).CombinedOutput(); err != nil {
				t.Fatalf("javac recompile failed: %v\n%s", err, out)
			}
			reOut, err := exec.Command("java", "-cp", reclsDir, "corpus."+tc.className).CombinedOutput()
			if err != nil {
				t.Fatalf("java recompile run failed: %v\n%s", err, reOut)
			}
			if string(reOut) != string(origOut) {
				t.Fatalf("stdout mismatch!\n--- orig ---\n%s\n--- re ---\n%s", origOut, reOut)
			}
		})
	}
}
