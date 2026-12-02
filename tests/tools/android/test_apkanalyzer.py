import unittest

from apk_facts.tools.android import apkanalyzer

from tests import fake_tool


class TestApkanalyzer(unittest.TestCase):
    def test_references(self):
        text = ("P r 0\t4\t32\tdalvik.system\n"
                "C r 0\t2\t16\tdalvik.system.DexClassLoader\n"
                "M r 0\t1\t8\tdalvik.system.DexClassLoader <init>(java.lang.String,java.lang.ClassLoader)\n"
                "M r 0\t1\t8\tdalvik.system.DexClassLoader java.lang.Class loadClass(java.lang.String)\n"
                "C r 0\t1\t8\tcom.example.X[]\n"
                "M d 1\t1\t659\tcom.app.A <init>()\n")
        m, c = apkanalyzer.references(text)
        self.assertEqual(m, {("dalvik.system.DexClassLoader", "<init>"), ("dalvik.system.DexClassLoader", "loadClass")})
        self.assertEqual(c, {"dalvik.system.DexClassLoader"})


class TestCalls(unittest.TestCase):
    def test_manifest_and_dex_packages(self):
        tool = fake_tool.make("apkanalyzer", [
            {"when": "manifest print", "stdout": "<manifest package='a'/>"},
            {"when": "dex packages", "stdout": "C r\t0\t0\ta.B\nM r\t1\t1\ta.B void run()\n"}])
        self.assertEqual(apkanalyzer.manifest_print(tool, "a.apk").stdout, "<manifest package='a'/>")
        methods, classes, res = apkanalyzer.dex_packages(tool, "a.apk")
        self.assertEqual((methods, classes, res.returncode), ({("a.B", "run")}, {"a.B"}, 0))


class TestReferencesEdges(unittest.TestCase):
    def test_short_and_defined_lines_are_ignored(self):
        text = "P d 1 2 a\nC d\t1\t1\ta.Def\nC r\t0\t0\ta.B[]\nM r\t1\t1\tsem_parenteses\n"
        self.assertEqual(apkanalyzer.references(text), (set(), set()))
