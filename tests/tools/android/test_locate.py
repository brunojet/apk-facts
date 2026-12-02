import os
import subprocess
import tempfile
import unittest
from unittest import mock

from apk_facts.tools.android import locate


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
                a = locate.apkanalyzer()
                self.assertEqual(a.argv[:2], ["/bin/java", "-Xmx300m"])
                self.assertIn(f"-Dcom.android.sdklib.toolsdir={ct}", a.argv)
                self.assertEqual(a.argv[-1], locate.APKANALYZER_MAIN)
                self.assertEqual(a.version, "cmdline-tools 23.0")
                s = locate.apksigner()
                self.assertTrue(s.argv[-1].endswith(os.path.join("35.0.0", "lib", "apksigner.jar")))
                jars = [os.path.basename(j) for j in locate.dexlib2_classpath()]
                self.assertIn("smali-dexlib2-3.0.9.jar", jars)
                self.assertIn("guava-33.4.0-jre.jar", jars)
                self.assertEqual(locate.dexlib2_version(), "3.0.9")

    def test_explicit_version_must_exist(self):
        with tempfile.TemporaryDirectory() as root:
            self._fake_sdk(root)
            with mock.patch.dict(os.environ, {"ANDROID_HOME": root, "ANDROID_BUILD_TOOLS_VERSION": "99.0.0"}):
                with self.assertRaises(locate.ToolNotFound):
                    locate.build_tools_dir()

    def test_xmx_validated(self):
        with mock.patch.dict(os.environ, {"APK_FACTS_JVM_XMX": "512m; rm -rf /"}):
            with self.assertRaises(ValueError):
                locate.jvm_xmx()

VARS = ("ANDROID_HOME", "ANDROID_SDK_ROOT", "ANDROID_NDK_HOME", "ANDROID_NDK_ROOT", "ANDROID_BUILD_TOOLS_VERSION",
        "ANDROID_CMDLINE_TOOLS_VERSION", "JAVA_HOME", "APK_FACTS_JAVA", "APK_FACTS_APKSIGNER",
        "APK_FACTS_APKANALYZER_HOME", "APK_FACTS_LLVM_READELF", "APK_FACTS_LLVM_NM", "APK_FACTS_DEXLIB2_CLASSPATH",
        "APK_FACTS_JVM_XMX")


def touch(path, text=""):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    return path


class LocateCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        clean = {k: v for k, v in os.environ.items() if k not in VARS}
        patcher = mock.patch.dict(os.environ, clean, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        for name in ("which",):
            p = mock.patch.object(locate.shutil, name, return_value=None)
            self.which = p.start()
            self.addCleanup(p.stop)

    def env(self, **kw):
        os.environ.update(kw)


class TestJava(LocateCase):
    def test_override_then_java_home_then_path(self):
        self.env(APK_FACTS_JAVA="/opt/java")
        self.assertEqual(locate.java(), "/opt/java")
        del os.environ["APK_FACTS_JAVA"]
        exe = touch(os.path.join(self.root, "jdk", "bin", "java" + locate.EXE))
        self.env(JAVA_HOME=os.path.join(self.root, "jdk"))
        self.assertEqual(locate.java(), exe)
        del os.environ["JAVA_HOME"]
        self.which.return_value = "/usr/bin/java"
        self.assertEqual(locate.java(), "/usr/bin/java")

    def test_not_found(self):
        with self.assertRaisesRegex(locate.ToolNotFound, "JAVA_HOME"):
            locate.java()

    def test_java_home_without_binary_falls_back(self):
        os.makedirs(os.path.join(self.root, "jdk"))
        self.env(JAVA_HOME=os.path.join(self.root, "jdk"))
        with self.assertRaises(locate.ToolNotFound):
            locate.java()

    def test_version(self):
        self.env(APK_FACTS_JAVA="java")
        for text, want in (('openjdk version "17.0.2"', 17), ('java version "1.8.0_31"', 8), ("lixo", None)):
            done = subprocess.CompletedProcess([], 0, "", text)
            with mock.patch.object(locate.subprocess, "run", return_value=done):
                self.assertEqual(locate.java_version(), want)


class TestSdkDirs(LocateCase):
    def test_no_sdk(self):
        self.assertIsNone(locate.sdk_root())
        self.assertIsNone(locate.build_tools_dir())
        self.assertIsNone(locate.cmdline_tools_dir())
        self.assertIsNone(locate.ndk_dir())

    def test_sdk_root_alias(self):
        self.env(ANDROID_SDK_ROOT=self.root)
        self.assertEqual(locate.sdk_root(), self.root)

    def test_cmdline_tools_highest_or_explicit(self):
        for v in ("9.0", "12.0"):
            os.makedirs(os.path.join(self.root, "cmdline-tools", v))
        self.env(ANDROID_HOME=self.root)
        self.assertTrue(locate.cmdline_tools_dir().endswith("12.0"))
        self.env(ANDROID_CMDLINE_TOOLS_VERSION="9.0")
        self.assertTrue(locate.cmdline_tools_dir().endswith("9.0"))
        self.env(ANDROID_CMDLINE_TOOLS_VERSION="99")
        with self.assertRaises(locate.ToolNotFound):
            locate.cmdline_tools_dir()

    def test_ndk_from_env_or_sdk(self):
        os.makedirs(os.path.join(self.root, "ndk", "25.1"))
        os.makedirs(os.path.join(self.root, "ndk", "26.1"))
        self.env(ANDROID_HOME=self.root)
        self.assertTrue(locate.ndk_dir().endswith("26.1"))
        self.env(ANDROID_NDK_HOME=os.path.join(self.root, "ndk", "25.1"))
        self.assertTrue(locate.ndk_dir().endswith("25.1"))

    def test_props_missing_file(self):
        self.assertEqual(locate._props(os.path.join(self.root, "nada")), {})


class TestTools(LocateCase):
    def test_apksigner_override_jar_or_exe(self):
        self.env(APK_FACTS_JAVA="java", APK_FACTS_APKSIGNER="/x/apksigner.jar")
        self.assertEqual(locate.apksigner().argv, ["java", "-Xmx512m", "-jar", "/x/apksigner.jar"])
        self.env(APK_FACTS_APKSIGNER="/x/apksigner")
        self.assertEqual(locate.apksigner().argv, ["/x/apksigner"])

    def test_apksigner_path_or_missing(self):
        with self.assertRaises(locate.ToolNotFound):
            locate.apksigner()
        self.which.return_value = "/usr/bin/apksigner"
        self.assertEqual(locate.apksigner().version, "PATH /usr/bin/apksigner")

    def test_apkanalyzer_missing(self):
        with self.assertRaisesRegex(locate.ToolNotFound, "cmdline-tools"):
            locate.apkanalyzer()
        self.env(APK_FACTS_APKANALYZER_HOME=self.root)
        with self.assertRaisesRegex(locate.ToolNotFound, "apkanalyzer nao encontrado"):
            locate.apkanalyzer()

    def test_llvm_override_ndk_path_missing(self):
        self.env(APK_FACTS_LLVM_NM="/x/nm")
        self.assertEqual(locate.llvm_nm().argv, ["/x/nm"])
        nd = os.path.join(self.root, "ndk")
        exe = touch(os.path.join(nd, "toolchains", "llvm", "prebuilt", "host", "bin", "llvm-readelf" + locate.EXE))
        touch(os.path.join(nd, "source.properties"), "Pkg.Revision = 26.1\n")
        self.env(ANDROID_NDK_HOME=nd)
        tool = locate.llvm_readelf()
        self.assertEqual((tool.argv, tool.version), ([exe], "ndk 26.1"))
        del os.environ["ANDROID_NDK_HOME"]
        with self.assertRaisesRegex(locate.ToolNotFound, "llvm-readelf"):
            locate.llvm_readelf()
        self.which.return_value = "/usr/bin/llvm-readelf"
        self.assertEqual(locate.llvm_readelf().version, "PATH /usr/bin/llvm-readelf")


class TestDexlib2(LocateCase):
    def test_classpath_from_env(self):
        jar = touch(os.path.join(self.root, "smali-dexlib2-3.0.9.jar"))
        self.env(APK_FACTS_DEXLIB2_CLASSPATH=jar + os.pathsep)
        self.assertEqual(locate.dexlib2_classpath(), [jar])
        self.env(APK_FACTS_DEXLIB2_CLASSPATH=jar + os.pathsep + "/nada.jar")
        with self.assertRaisesRegex(locate.ToolNotFound, "ausentes"):
            locate.dexlib2_classpath()

    def test_classpath_missing(self):
        with self.assertRaisesRegex(locate.ToolNotFound, "dexlib2 nao encontrada"):
            locate.dexlib2_classpath()
        self.env(APK_FACTS_APKANALYZER_HOME=self.root)
        with self.assertRaisesRegex(locate.ToolNotFound, "smali-dexlib2 nao encontrada"):
            locate.dexlib2_classpath()

    def test_version_unknown(self):
        self.assertEqual(locate.dexlib2_version(["/x/outro.jar"]), "?")


class TestDoctor(LocateCase):
    def patch(self, **fns):
        for name, fn in fns.items():
            p = mock.patch.object(locate, name, side_effect=fn)
            p.start()
            self.addCleanup(p.stop)

    def test_reports_each_tool(self):
        tool = locate.Tool("x", ["x"], "v1")

        def missing():
            raise locate.ToolNotFound("sem nm")
        self.patch(java=lambda: "java", java_version=lambda: 17, apksigner=lambda: tool, apkanalyzer=lambda: tool,
                   llvm_readelf=lambda: tool, llvm_nm=missing, dexlib2_version=lambda: "3.0.9")
        st = locate.doctor()
        self.assertEqual(st["java"], {"ok": True, "info": "java (Java 17)"})
        self.assertEqual(st["llvm-nm"], {"ok": False, "info": "sem nm"})
        self.assertEqual((st["dexlib2"]["info"], st["jvm_xmx"]["info"]), ("dexlib2 3.0.9", "512m"))
        self.assertIn("cryptography", st)
        self.assertEqual((st["timeout"]["info"], st["max_output"]["info"]), ("300s", "256 MB"))

    def test_invalid_setting_is_reported_not_raised(self):
        with mock.patch.dict(os.environ, {"APK_FACTS_JVM_XMX": "x", "APK_FACTS_TIMEOUT": "0"}):
            st = locate.doctor()
        self.assertEqual((st["jvm_xmx"]["ok"], st["timeout"]["ok"]), (False, False))
        self.assertIn("APK_FACTS_TIMEOUT", st["timeout"]["info"])

    def test_old_java_blocks_apkanalyzer(self):
        tool = locate.Tool("x", ["x"], "v1")
        self.patch(java=lambda: "java", java_version=lambda: 11, apksigner=lambda: tool, apkanalyzer=lambda: tool,
                   llvm_readelf=lambda: tool, llvm_nm=lambda: tool, dexlib2_version=lambda: "3.0.9")
        self.assertEqual(locate.doctor()["apkanalyzer"], {"ok": False, "info": "exige Java 17+ (encontrado 11)"})

    def test_missing_python_lib(self):
        tool = locate.Tool("x", ["x"], "v1")
        self.patch(java=lambda: "java", java_version=lambda: 17, apksigner=lambda: tool, apkanalyzer=lambda: tool,
                   llvm_readelf=lambda: tool, llvm_nm=lambda: tool, dexlib2_version=lambda: "3.0.9")
        real_import = __import__

        def no_jpype(name, *a, **kw):
            if name == "jpype":
                raise ImportError("sem jpype")
            return real_import(name, *a, **kw)
        with mock.patch("builtins.__import__", side_effect=no_jpype):
            self.assertEqual(locate.doctor()["jpype"], {"ok": False, "info": "sem jpype"})


class TestFallbacks(LocateCase):
    def test_build_tools_highest_without_version(self):
        for v in ("34.0.0", "35.0.0"):
            os.makedirs(os.path.join(self.root, "build-tools", v))
        self.env(ANDROID_HOME=self.root)
        self.assertTrue(locate.build_tools_dir().endswith("35.0.0"))

    def test_build_tools_without_jar_falls_back_to_path(self):
        os.makedirs(os.path.join(self.root, "build-tools", "35.0.0"))
        self.env(ANDROID_HOME=self.root)
        self.which.return_value = "/usr/bin/apksigner"
        self.assertEqual(locate.apksigner().argv, ["/usr/bin/apksigner"])

    def test_ndk_without_llvm_falls_back_to_path(self):
        os.makedirs(os.path.join(self.root, "ndk"))
        self.env(ANDROID_NDK_HOME=os.path.join(self.root, "ndk"))
        self.which.return_value = "/usr/bin/llvm-nm"
        self.assertEqual(locate.llvm_nm().argv, ["/usr/bin/llvm-nm"])

    def test_build_tools_version_chosen_by_env(self):
        for v in ("34.0.0", "35.0.0"):
            os.makedirs(os.path.join(self.root, "build-tools", v))
        self.env(ANDROID_HOME=self.root, ANDROID_BUILD_TOOLS_VERSION="34.0.0")
        self.assertTrue(locate.build_tools_dir().endswith("34.0.0"))

    def test_mixed_version_names_do_not_break(self):
        for v in ("35.0.0", "android-4.4W", "36.0.0-rc1"):
            os.makedirs(os.path.join(self.root, "build-tools", v))
        self.env(ANDROID_HOME=self.root)
        self.assertTrue(locate.build_tools_dir().endswith("36.0.0-rc1"))  # versao numerica acima de nome com texto

    def test_system_llvm_picks_highest_version_folder(self):
        for v in ("14", "18", "9"):
            os.makedirs(os.path.join(self.root, f"llvm-{v}", "bin"))
            if v != "18":  # llvm-18 sem o binario: nao conta
                open(os.path.join(self.root, f"llvm-{v}", "bin", "llvm-nm"), "w").close()
        self.assertEqual(locate._system_llvm("llvm-nm", base=self.root),
                         os.path.join(self.root, "llvm-14", "bin", "llvm-nm"))
        self.assertIsNone(locate._system_llvm("llvm-readelf", base=self.root))

    def test_java_version_that_hangs_is_unknown(self):
        self.env(APK_FACTS_JAVA="java")
        with mock.patch.object(locate.subprocess, "run", side_effect=subprocess.TimeoutExpired("java", 30)) as run:
            self.assertIsNone(locate.java_version())
        self.assertEqual(run.call_args.kwargs["timeout"], locate.JAVA_VERSION_TIMEOUT)
