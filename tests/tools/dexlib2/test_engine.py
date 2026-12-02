"""O motor com DEX falsos: ordem das fases, filtro por opcode e loop so quando algum detector pede."""
import unittest

from apk_facts.tools.dexlib2.engine import Detector, walk

from .fakes import JList, Obj, site


def _dex(ops):
    ins = [Obj(opcode=o) for o in ops]
    meth = Obj(name="m", implementation=Obj(instructions=ins))
    return Obj(classes=[Obj(type="La/B;", methods=[meth, Obj(name="abstrato", implementation=None)])])


class Rec(Detector):
    def __init__(self, name, ops, wants, log):
        self.name, self.opcodes, self.wants, self.log = name, frozenset(ops), wants, log

    def on_class(self, dex, cls, desc):
        self.log.append(("class", self.name, dex, desc))

    def index(self, dex, dexfile):
        self.log.append(("index", self.name, dex))
        return self.wants

    def on_instruction(self, site, ins):
        self.log.append(("ins", self.name, site.dex, site.class_desc, site.method_name, ins.getOpcode()))

    def dex_stats(self, dex):
        return {self.name: dex}


class TestEngine(unittest.TestCase):
    def test_phases_and_dispatch(self):
        log = []
        a, b = Rec("a", {"X"}, True, log), Rec("b", {"Y"}, False, log)
        stats = walk([("d1", _dex(["X", "Y", "Z", "X"])), ("d2", _dex(["Y"]))], [a, b])
        # fase de classes em TODAS as DEX antes de qualquer indice
        self.assertEqual([e[0] for e in log[:4]], ["class"] * 4)
        self.assertEqual(log[4][0], "index")
        ins = [e for e in log if e[0] == "ins"]
        self.assertEqual(ins, [("ins", "a", "d1", "La/B;", "m", "X")] * 2)  # b nao pediu loop; Y/Z ignorados
        self.assertEqual(stats[0], {"dex": "d1", "methods_with_code": 1, "instructions": 4, "a": "d1", "b": "d1"})
        self.assertEqual(stats[1]["instructions"], 1)

    def test_no_loop_when_nobody_asks(self):
        stats = walk([("d1", _dex(["X"]))], [Detector()])
        self.assertEqual((stats[0]["methods_with_code"], stats[0]["instructions"]), (0, 0))

    def test_site_reads_method_lazily(self):
        calls = []
        m = Obj(parameterTypes=["I", "Ljava/lang/String;"], returnType="V")
        m.getName = lambda: calls.append("name") or "go"
        s = site()
        s.method = m
        self.assertEqual(calls, [])
        self.assertEqual((s.method_name, s.method_name), ("go", "go"))
        self.assertEqual(calls, ["name"])  # lido uma vez so
        self.assertEqual(s.method_proto, "(ILjava/lang/String;)V")


class JavaText:
    """Texto Java com surrogate solto: str() falha como no JPype; toString().getBytes() devolve os bytes."""

    def __str__(self):
        raise UnicodeDecodeError("utf-8", b"\xed", 0, 1, "surrogate")

    def toString(self):
        return self

    def getBytes(self, charset):
        return b"a?b"


class TestDefaultsAndText(unittest.TestCase):
    def test_detector_defaults_do_nothing(self):
        d = Detector()
        self.assertIsNone(d.on_instruction(None, None))
        self.assertEqual((d.dex_stats("x"), d.result(), d.index("x", None)), ({}, {}, False))

    def test_lossy_text_is_counted(self):
        from apk_facts.tools.dexlib2 import engine
        before = engine.lossy_text()
        self.assertEqual(engine.js(JavaText()), "a?b")
        self.assertEqual(engine.lossy_text(), before + 1)


class TestArrayBytes(unittest.TestCase):
    def test_limit_checked_before_reading(self):
        from apk_facts.tools.dexlib2.engine import array_bytes
        ins = Obj(arrayElements=JList([104, -1, 0]))
        self.assertEqual(array_bytes(ins, 3), b"h\xff\x00")
        self.assertIsNone(array_bytes(ins, 2))


class TestDefaultIssues(unittest.TestCase):
    def test_detector_reads_everything_by_default(self):
        self.assertEqual(Detector().issues(), [])
