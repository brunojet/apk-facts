import os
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
