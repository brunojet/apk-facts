"""jvm.py sem JVM: os modulos Java (jpype, com.android..., java.io) sao trocados por falsos."""
import sys
import types
import unittest
from unittest import mock

from apk_facts.tools.dexlib2 import jvm


def fake_modules(calls):
    jpype = types.ModuleType("jpype")
    jpype.startJVM = lambda *a, **kw: calls.append(("startJVM", a, kw))
    dexlib2 = types.ModuleType("com.android.tools.smali.dexlib2")
    dexlib2.Opcode, dexlib2.ReferenceType = "Opcode", "ReferenceType"

    class Entry:
        def __init__(self, name):
            self.name = name

        def getDexFile(self):
            return "dexfile:" + self.name

    class Container:
        def getDexEntryNames(self):
            return ["classes2.dex", "classes.dex"]

        def getEntry(self, name):
            return Entry(name)

    dexlib2.DexFileFactory = types.SimpleNamespace(
        loadDexContainer=lambda f, op: calls.append(("load", f, op)) or Container())
    dexlib2.Opcodes = types.SimpleNamespace(forApi=lambda level: f"api{level}")
    java_io = types.ModuleType("java.io")
    java_io.File = lambda p: f"File({p})"
    return {"jpype": jpype, "jpype.imports": types.ModuleType("jpype.imports"),
            "com": types.ModuleType("com"), "com.android": types.ModuleType("com.android"),
            "com.android.tools": types.ModuleType("com.android.tools"),
            "com.android.tools.smali": types.ModuleType("com.android.tools.smali"),
            "com.android.tools.smali.dexlib2": dexlib2,
            "java": types.ModuleType("java"), "java.io": java_io}


class TestJvm(unittest.TestCase):
    def test_start_limits_heap_and_returns_classes(self):
        calls = []
        with mock.patch.dict(sys.modules, fake_modules(calls)):
            jv = jvm.start(["a.jar"], "256m")
        name, args, kw = calls[0]
        self.assertEqual(args, ("-Xmx256m", "-XX:+ExitOnOutOfMemoryError"))
        self.assertEqual((kw["classpath"], kw["convertStrings"]), (["a.jar"], False))
        self.assertEqual((jv.Opcode, jv.ReferenceType), ("Opcode", "ReferenceType"))

    def test_open_dexes_sorted_by_name(self):
        calls = []
        with mock.patch.dict(sys.modules, fake_modules(calls)):
            dexes = jvm.open_dexes("a.apk", "28")
        self.assertEqual(calls, [("load", "File(a.apk)", "api28")])
        self.assertEqual(dexes, [("classes.dex", "dexfile:classes.dex"), ("classes2.dex", "dexfile:classes2.dex")])
