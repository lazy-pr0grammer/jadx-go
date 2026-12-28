# Test fixtures

These files are copied from the upstream Java JADX checkout so this Go repository can run its tests without sibling directories. The source tree is Apache 2.0 licensed; see the repository `LICENSE` and `NOTICE`.

| Local file | Upstream source path |
| --- | --- |
| `fixtures/hello.dex` | `jadx-cli/src/test/resources/samples/hello.dex` |
| `fixtures/small.apk` | `jadx-cli/src/test/resources/samples/small.apk` |
| `fixtures/resources-only.apk` | `jadx-cli/src/test/resources/samples/resources-only.apk` |
| `fixtures/test-lib.aar` | `jadx-cli/src/test/resources/samples/test-lib.aar` |
| `fixtures/HelloWorld.class` | `jadx-cli/src/test/resources/samples/HelloWorld.class` |
| `fixtures/HelloWorld.smali` | `jadx-cli/src/test/resources/samples/HelloWorld.smali` |
| `fixtures/app-with-fake-dex.apk` | `jadx-core/src/test/resources/test-samples/app-with-fake-dex.apk` |
| `fixtures/params.smali` | `jadx-gui/src/test/smali/params.smali` |
| `fixtures/switch.smali` | `jadx-gui/src/test/smali/switch.smali` |
| `fixtures/core.jcst` | `jadx-core/src/main/resources/clst/core.jcst` |

Keep the fixture paths stable when updating tests. Do not add private APKs or secrets here.
