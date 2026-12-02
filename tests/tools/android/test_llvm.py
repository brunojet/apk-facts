import unittest

from apk_facts.tools.android import llvm

from tests import fake_tool


class TestLlvm(unittest.TestCase):
    def test_needed_libs(self):
        text = "\nFile: lib.so\nNeededLibraries [\n  libc.so\n  libc++_shared.so\n]\n"
        self.assertEqual(llvm.needed_libs(text), ["libc.so", "libc++_shared.so"])
        self.assertEqual(llvm.needed_libs("NeededLibraries [\n]\n"), [])

    def test_parse_nm(self):
        text = "Java_a_B_c T 100 10\nJNI_OnLoad T 200 4\nfraco w\nmalloc U\nmalloc U\nfree U\n\n"
        self.assertEqual(llvm.parse_nm(text), (["Java_a_B_c", "JNI_OnLoad"], ["free", "malloc"]))


class TestRun(unittest.TestCase):
    def test_readelf_json_and_needed(self):
        tool = fake_tool.make("llvm-readelf", [
            {"when": "--needed-libs", "stdout": "NeededLibraries [\n  libc.so\n]\n"},
            {"when": "JSON", "stdout": '[{"FileSummary": {"File": "/tmp/x"}}]', "stderr": "aviso"}])
        r = llvm.readelf(tool, "x.so")
        self.assertEqual(r.elf["NeededLibraries"], ["libc.so"])
        self.assertEqual((r.exit_code, r.stderr, len(r.runs)), (0, "aviso", 2))

    def test_readelf_invalid_or_empty_json(self):
        bad = fake_tool.make("llvm-readelf", [{"when": "JSON", "stdout": "[{nao json", "code": 1}, {"stdout": ""}])
        r = llvm.readelf(bad, "x.so")
        self.assertEqual((r.elf, r.exit_code, r.stderr), (None, 1, None))
        empty = fake_tool.make("llvm-readelf", [{"stdout": ""}])
        self.assertIsNone(llvm.readelf(empty, "x.so").elf)

    def test_nm(self):
        tool = fake_tool.make("llvm-nm", [{"stdout": "Java_a_B_c T 0 0\nmalloc U\n"}])
        n = llvm.nm(tool, "x.so")
        self.assertEqual((n.defined, n.imported, n.exit_code), (["Java_a_B_c"], ["malloc"], 0))

    def test_readelf_unexpected_json_shape(self):
        for stdout in ("[]", "[1]", '"texto"'):
            tool = fake_tool.make("llvm-readelf", [{"stdout": stdout}])
            self.assertIsNone(llvm.readelf(tool, "x.so").elf)
        tool = fake_tool.make("llvm-readelf", [{"stdout": '{"FileSummary": {}}'}])
        self.assertEqual(llvm.readelf(tool, "x.so").elf, {"FileSummary": {}, "NeededLibraries": []})

    def test_nm_keeps_stderr_tail(self):
        tool = fake_tool.make("llvm-nm", [{"stdout": "", "stderr": "nm: erro", "code": 1}])
        self.assertEqual((llvm.nm(tool, "x.so").stderr, llvm.nm(tool, "x.so").exit_code), ("nm: erro", 1))
