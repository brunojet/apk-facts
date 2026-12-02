import os
import tempfile
import unittest
from unittest import mock

from apk_facts.facts import native_libs
from apk_facts.runner import Context
from apk_facts.tools.android import llvm

from .. import fake_apk, fake_tool


class TestNativeLibs(unittest.TestCase):
    def test_jni_exports(self):
        self.assertEqual(native_libs.jni_exports(["z", "Java_a_B_c", "JNI_OnLoad", "JNI_Other", "JNI_OnUnload"]),
                         ["JNI_OnLoad", "JNI_OnUnload", "Java_a_B_c"])

    def test_library_record_uses_path_inside_apk(self):
        elf = llvm.ReadElf({"FileSummary": {"File": "/tmp/entry.bin"}}, 0, None, [])
        nm = llvm.Nm(["Java_a_B_c", "f"], ["malloc"], 0, None)
        rec = native_libs.library_record("lib/x.so", 10, elf, nm)
        self.assertEqual(rec["readelf"]["FileSummary"]["File"], "lib/x.so")
        self.assertEqual(rec["symbols"], {"jni_exports": ["Java_a_B_c"], "defined_count": 2,
                                          "imported": ["malloc"], "exit_code": 0})

    def test_library_record_without_readelf_json(self):
        rec = native_libs.library_record("lib/x.so", 10, llvm.ReadElf(None, 1, "erro", []), llvm.Nm([], [], 1, None))
        self.assertEqual((rec["readelf"], rec["readelf_exit_code"], rec["readelf_stderr"]), (None, 1, "erro"))

    def test_extract_only_elf_entries(self):
        readelf = fake_tool.make("llvm-readelf", [{"when": "--needed-libs", "stdout": "NeededLibraries [\n libc.so\n]"},
                                                  {"stdout": '[{"FileSummary": {"File": "tmp"}}]'}])
        nm = fake_tool.make("llvm-nm", [{"stdout": "JNI_OnLoad T 0 0\n"}])
        with tempfile.TemporaryDirectory() as tmp:
            apk = fake_apk.make(os.path.join(tmp, "a.apk"))
            with mock.patch.object(native_libs.locate, "llvm_readelf", return_value=readelf), \
                    mock.patch.object(native_libs.locate, "llvm_nm", return_value=nm):
                res = native_libs.extract(Context(apk, "00", "cfg.json"))
        data, tools = res.data, res.tools
        self.assertEqual(res.issues, [])  # readelf e nm leram tudo
        self.assertEqual(data["count"], 1)
        lib = data["libraries"][0]
        self.assertEqual((lib["name"], lib["readelf"]["NeededLibraries"]), ("lib/arm64-v8a/libx.so", ["libc.so"]))
        self.assertEqual(lib["symbols"]["jni_exports"], ["JNI_OnLoad"])
        self.assertEqual([(t["name"], t["runs"]) for t in tools], [("llvm-readelf", 2), ("llvm-nm", 1)])


class TestIssues(unittest.TestCase):
    def test_each_failed_tool_is_an_issue(self):
        ok_elf = llvm.ReadElf({"FileSummary": {}}, 0, None, [])
        ok_nm = llvm.Nm([], [], 0, None)
        self.assertEqual(native_libs.library_issues("lib/x.so", ok_elf, ok_nm), [])
        bad = native_libs.library_issues("lib/x.so", llvm.ReadElf(None, 0, None, []), llvm.Nm([], [], 2, None, "boom"))
        self.assertEqual(bad, [
            {"item": "lib/x.so", "tool": "llvm-readelf", "reason": "unreadable_output", "returncode": 0,
             "stderr_tail": None},
            {"item": "lib/x.so", "tool": "llvm-nm", "reason": "exit_code", "returncode": 2, "stderr_tail": "boom"}])
