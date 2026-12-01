"""Testes do apk-facts.

Unitarios: sem SDK. Amostras: precisam de APK_SAMPLES_DIR (pasta com APKs) e das ferramentas
(ANDROID_HOME com cmdline-tools e build-tools/aapt2, Java 17+, llvm-readelf/nm, JPype)."""
import io
import json
import os
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

from apk_facts import proc, toolchain
from apk_facts.facts import crosscheck, files, manifest, signature
from apk_facts.targets import java_name, load_targets
from apk_facts.toolchain import Tool

SAMPLES = os.environ.get("APK_SAMPLES_DIR")


class TestToolchain(unittest.TestCase):
    def _fake_sdk(self, root):
        ct = os.path.join(root, "cmdline-tools", "latest")
        os.makedirs(os.path.join(ct, "lib", "external", "com", "android", "tools", "smali", "smali-dexlib2", "3.0.9"))
        os.makedirs(os.path.join(ct, "lib", "external", "com", "google", "guava", "guava", "33.4.0-jre"))
        for p in ("lib/apkanalyzer-classpath.jar",
                  "lib/external/com/android/tools/smali/smali-dexlib2/3.0.9/smali-dexlib2-3.0.9.jar",
                  "lib/external/com/google/guava/guava/33.4.0-jre/guava-33.4.0-jre.jar"):
            open(os.path.join(ct, p), "w").close()
        with open(os.path.join(ct, "source.properties"), "w") as f:
            f.write("Pkg.Revision=23.0\n")
        bt = os.path.join(root, "build-tools", "35.0.0", "lib")
        os.makedirs(bt)
        open(os.path.join(bt, "apksigner.jar"), "w").close()
        os.makedirs(os.path.join(root, "build-tools", "34.0.0"))
        return ct

    def test_resolve_from_android_home(self):
        with tempfile.TemporaryDirectory() as root:
            ct = self._fake_sdk(root)
            env = {"ANDROID_HOME": root, "APK_FACTS_JAVA": "/bin/java", "APK_FACTS_JVM_XMX": "300m"}
            with mock.patch.dict(os.environ, env, clear=False):
                for k in ("ANDROID_BUILD_TOOLS_VERSION", "ANDROID_CMDLINE_TOOLS_VERSION", "APK_FACTS_DEXLIB2_CLASSPATH",
                          "APK_FACTS_APKSIGNER", "APK_FACTS_APKANALYZER_HOME"):
                    os.environ.pop(k, None)
                a = toolchain.apkanalyzer()
                self.assertEqual(a.argv[:2], ["/bin/java", "-Xmx300m"])
                self.assertIn(f"-Dcom.android.sdklib.toolsdir={ct}", a.argv)
                self.assertEqual(a.argv[-1], toolchain.APKANALYZER_MAIN)
                self.assertEqual(a.version, "cmdline-tools 23.0")
                s = toolchain.apksigner()
                self.assertTrue(s.argv[-1].endswith(os.path.join("35.0.0", "lib", "apksigner.jar")))
                jars = [os.path.basename(j) for j in toolchain.dexlib2_classpath()]
                self.assertIn("smali-dexlib2-3.0.9.jar", jars)
                self.assertIn("guava-33.4.0-jre.jar", jars)
                self.assertEqual(toolchain.dexlib2_version(), "3.0.9")

    def test_explicit_version_must_exist(self):
        with tempfile.TemporaryDirectory() as root:
            self._fake_sdk(root)
            with mock.patch.dict(os.environ, {"ANDROID_HOME": root, "ANDROID_BUILD_TOOLS_VERSION": "99.0.0"}):
                with self.assertRaises(toolchain.ToolNotFound):
                    toolchain.build_tools_dir()

    def test_xmx_validated(self):
        with mock.patch.dict(os.environ, {"APK_FACTS_JVM_XMX": "512m; rm -rf /"}):
            with self.assertRaises(ValueError):
                toolchain.jvm_xmx()


class TestProc(unittest.TestCase):
    def py(self, code):
        return Tool("py", [sys.executable, "-c", code])

    def test_ok_and_peak(self):
        r = proc.run(self.py("print('oi')"), [])
        self.assertEqual(r.stdout.strip(), "oi")
        if hasattr(os, "wait4"):
            self.assertIsInstance(r.peak_rss_mb, int)

    def test_exit_code_is_error(self):
        with self.assertRaises(proc.ToolError):
            proc.run(self.py("import sys; sys.exit(2)"), [])
        self.assertEqual(proc.run(self.py("import sys; sys.exit(2)"), [], check=False).returncode, 2)

    def test_timeout(self):
        with self.assertRaisesRegex(proc.ToolError, "tempo limite"):
            proc.run(self.py("import time; time.sleep(30)"), [], timeout=1)

    def test_output_limit(self):
        with self.assertRaisesRegex(proc.ToolError, "saida acima"):
            proc.run(self.py("import sys\nwhile True: sys.stdout.write('x'*65536)"), [], max_output=1 << 20)


class TestParsers(unittest.TestCase):
    def test_signature_parse(self):
        text = """Verifies
Verified using v1 scheme (JAR signing): true
Verified using v2 scheme (APK Signature Scheme v2): false
Verified using v3.1 scheme (APK Signature Scheme v3.1): false
Verified for SourceStamp: false
Number of signers: 1
Signer #1 certificate DN: CN=Example, OU=Dev, O=Example Org
Signer #1 certificate SHA-256 digest: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
Signer #1 key size (bits): 2048
WARNING: META-INF/x not protected
"""
        d = signature.parse(text)
        self.assertTrue(d["verifies"])
        self.assertTrue(d["schemes"]["v1"]["verified"])
        self.assertFalse(d["schemes"]["v3.1"]["verified"])
        self.assertEqual(d["signers"][0]["certificate SHA-256 digest"][:8], "01234567")
        self.assertEqual(d["signers"][0]["certificate DN"], "CN=Example, OU=Dev, O=Example Org")
        self.assertEqual(len(d["warnings"]), 1)
        self.assertFalse(signature.parse("DOES NOT VERIFY\nERROR: x")["verifies"])

    def test_manifest_tree_and_summary(self):
        import xml.etree.ElementTree as ET
        xml = """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="a.b"
                   android:versionCode="7"><uses-sdk android:minSdkVersion="30"/>
                   <uses-permission android:name="android.permission.INTERNET"/>
                   <application android:debuggable="true"><service android:name=".S"/></application></manifest>"""
        root = ET.fromstring(xml)
        s = manifest._summary(root)
        self.assertEqual((s["package"], s["version_code"], s["min_sdk"], s["target_sdk"]), ("a.b", "7", "30", None))
        self.assertEqual(s["uses_permissions"], ["android.permission.INTERNET"])
        self.assertEqual(s["components"][0], {"kind": "service", "name": ".S", "exported": None, "permission": None,
                                              "enabled": None, "intent_filters": 0})
        self.assertEqual(manifest._tree(root)["children"][0]["attrs"], {"android:minSdkVersion": "30"})

    def test_crosscheck_referenced(self):
        text = ("P r 0\t4\t32\tdalvik.system\n"
                "C r 0\t2\t16\tdalvik.system.DexClassLoader\n"
                "M r 0\t1\t8\tdalvik.system.DexClassLoader <init>(java.lang.String,java.lang.ClassLoader)\n"
                "M r 0\t1\t8\tdalvik.system.DexClassLoader java.lang.Class loadClass(java.lang.String)\n"
                "C r 0\t1\t8\tcom.example.X[]\n"
                "M d 1\t1\t659\tcom.app.A <init>()\n")
        m, c = crosscheck.referenced(text)
        self.assertEqual(m, {("dalvik.system.DexClassLoader", "<init>"), ("dalvik.system.DexClassLoader", "loadClass")})
        self.assertEqual(c, {"dalvik.system.DexClassLoader"})

    def test_targets_and_chain(self):
        from apk_facts.dexpass import superclass_chain
        meth, pref, names = load_targets({"call_targets": {
            "w": {"methods": {"android.webkit.WebView": ["addJavascriptInterface", "<init>"]}},
            "pos": {"class_prefixes": ["com.example.pos."]}}})
        self.assertEqual(meth["Landroid/webkit/WebView;"]["addJavascriptInterface"], ["w"])
        self.assertEqual(pref, [("Lcom/example/pos/", "pos")])
        self.assertNotIn("<init>", names)
        supers = {"La/RNC;": "La/Base;", "La/Base;": "Landroid/webkit/WebView;", "La/Loop;": "La/Loop2;",
                  "La/Loop2;": "La/Loop;"}
        self.assertEqual(superclass_chain("La/RNC;", supers), ["La/RNC;", "La/Base;", "Landroid/webkit/WebView;"])
        self.assertEqual(superclass_chain("La/Loop;", supers), ["La/Loop;", "La/Loop2;"])  # ciclo nao trava
        self.assertEqual(java_name("La/b/C;"), "a.b.C")
        self.assertEqual(java_name("[I"), "[I")

    def test_string_forms(self):
        from apk_facts.dexpass import string_forms
        f = string_forms({"string_targets": {"dcl": ["dalvik.system.DexClassLoader"]}})
        self.assertEqual(set(f), {"dalvik.system.DexClassLoader", "dalvik/system/DexClassLoader",
                                  "Ldalvik/system/DexClassLoader;"})
        self.assertEqual(f["dalvik/system/DexClassLoader"], ("dcl", "dalvik.system.DexClassLoader"))


class TestZipLimits(unittest.TestCase):
    def test_too_many_entries(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            for i in range(5):
                z.writestr(f"f{i}", b"x")
        with mock.patch.object(files, "MAX_ENTRIES", 3), zipfile.ZipFile(buf) as z:
            with self.assertRaisesRegex(RuntimeError, "entradas"):
                files.check_limits(z)

    def test_compression_ratio(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("bomb", b"\0" * (2 << 20))
        with mock.patch.object(files, "RATIO_MIN_SIZE", 1 << 20), zipfile.ZipFile(buf) as z:
            with self.assertRaisesRegex(RuntimeError, "taxa de compressao"):
                files.check_limits(z)


def _expectations():
    path = os.environ.get("APK_FACTS_EXPECTATIONS") or (os.path.join(SAMPLES, "expectations.json") if SAMPLES else None)
    if path and os.path.isfile(path):
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    return None


def _flat_calls(doc):
    """Cada chamada com os campos do alvo achatados (group, match, chain_last) para comparar com expectativas."""
    for c in doc["data"]["calls"]:
        for t in c["targets"]:
            yield dict(c, group=t["group"], match=t["match"],
                       chain_last=(t.get("superclass_chain") or [None])[-1])


def _matches(item, exp):
    for k, v in exp.items():
        if k.endswith("_prefix"):
            if not str(item.get(k[:-7], "")).startswith(v):
                return False
        elif item.get(k) != v:
            return False
    return True


@unittest.skipUnless(SAMPLES, "APK_SAMPLES_DIR nao definido")
class TestSamples(unittest.TestCase):
    """Roda todos os fatos em cada APK de APK_SAMPLES_DIR. Verificacoes genericas sempre; verificacoes
    especificas vem de um arquivo LOCAL (APK_SAMPLES_DIR/expectations.json ou APK_FACTS_EXPECTATIONS),
    que nao faz parte do projeto."""
    docs = {}

    @classmethod
    def setUpClass(cls):
        from apk_facts import runner
        cls.config = os.environ.get("APK_FACTS_CONFIG")
        cls.tmp = tempfile.TemporaryDirectory()
        cls.apks = sorted(n for n in os.listdir(SAMPLES) if n.endswith(".apk"))
        for apk in cls.apks:
            cls.docs[apk] = runner.run(os.path.join(SAMPLES, apk), list(runner.DEFAULT) + ["crosscheck"],
                                       cls.config, out_dir=os.path.join(cls.tmp.name, apk))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_all_ok_and_envelope(self):
        self.assertTrue(self.apks)
        for apk, docs in self.docs.items():
            for name, d in docs.items():
                self.assertTrue(d["ok"], f"{apk} {name}: {d['error']}")
                self.assertEqual(d["schema"], "apk-facts/3")
                self.assertEqual(d["section"], name)
                json.dumps(d)

    def test_crosscheck_no_divergence(self):
        for apk, docs in self.docs.items():
            d = docs["crosscheck"]["data"]
            self.assertEqual((d["referenced_without_call"], d["call_without_reference"]), ([], []), apk)

    def test_native_libs_names(self):
        for apk, docs in self.docs.items():
            for lb in docs["native_libs"]["data"]["libraries"]:
                self.assertEqual(lb["readelf"]["FileSummary"]["File"], lb["name"], apk)

    def test_no_hash_field(self):
        for apk, docs in self.docs.items():
            for c in docs["calls"]["data"]["calls"]:
                self.assertNotIn("caller_body_sha256", c)

    def test_expectations(self):
        exps = _expectations()
        if not exps:
            self.skipTest("sem expectations.json local")
        for apk, exp in exps.items():
            self.assertIn(apk, self.docs, f"{apk} nao esta em APK_SAMPLES_DIR")
            docs = self.docs[apk]
            with self.subTest(apk=apk):
                calls = list(_flat_calls(docs["calls"]))
                for want in exp.get("calls", []):
                    self.assertTrue(any(_matches(c, want) for c in calls), f"chamada esperada: {want}")
                arrays = docs["byte_arrays"]["data"]["arrays"]
                for want in exp.get("byte_array_urls_prefix", []):
                    self.assertTrue(any(u.startswith(want) for a in arrays for u in a["urls"]), want)
                if "strings_count" in exp:
                    self.assertEqual(docs["strings"]["data"]["count"], exp["strings_count"])
                if "manifest_package" in exp:
                    self.assertEqual(docs["manifest"]["data"]["summary"]["package"], exp["manifest_package"])
                if "certificate_sha256" in exp:
                    self.assertEqual(docs["signature"]["data"]["signers"][0]["certificate SHA-256 digest"],
                                     exp["certificate_sha256"])
                for scheme in exp.get("schemes_verified", []):
                    self.assertTrue(docs["signature"]["data"]["schemes"][scheme]["verified"], scheme)

    def test_heap_exhaustion_is_error(self):
        from apk_facts import runner
        biggest = max(self.apks, key=lambda n: os.path.getsize(os.path.join(SAMPLES, n)))
        with mock.patch.dict(os.environ, {"APK_FACTS_JVM_XMX": "24m"}):
            d = runner.run(os.path.join(SAMPLES, biggest), ["calls"])["calls"]
        self.assertFalse(d["ok"])
        self.assertIn("OutOfMemoryError", d["error"])
        self.assertIsNone(d["data"])


if __name__ == "__main__":
    unittest.main()
