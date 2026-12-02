import unittest

from apk_facts.facts.dex.detectors import constants as c

from ..fakes import Obj

CFG = {"constant_targets": {"sdk": {"class_prefixes": ["a.b."]}}}


class TestConstants(unittest.TestCase):
    def test_prefixes(self):
        self.assertEqual(c.prefixes(CFG), [("La/b/", "sdk")])
        self.assertEqual(c.prefixes({}), [])

    def test_value_of(self):
        def v(t, x):
            return c.value_of(Obj(valueType=t, value=x))
        self.assertEqual(v(0x17, "4.3.23"), "4.3.23")
        self.assertEqual(v(0x04, 244), 244)
        self.assertIs(v(0x1F, True), True)
        self.assertEqual(v(0x03, "A"), "A")  # char
        self.assertEqual(v(0x10, float("nan")), "nan")
        self.assertIsNone(v(0x1E, None))  # null
        self.assertIsNone(v(0x18, "La/B;"))  # tipo

    def test_on_class(self):
        def f(name, flags, iv):
            return Obj(name=name, accessFlags=flags, initialValue=iv, type="Ljava/lang/String;")
        cls = Obj(staticFields=[f("VERSION_NAME", 0x19, Obj(valueType=0x17, value="1.2.3")),
                                f("MUTAVEL", 0x09, Obj(valueType=0x17, value="x")),
                                f("SEM_VALOR", 0x19, None)])
        d = c.Constants(CFG, None)
        d.on_class("classes.dex", cls, "La/b/BuildConfig;")
        d.on_class("classes.dex", cls, "Lc/d/BuildConfig;")  # fora do prefixo
        self.assertEqual(d.result()["constants"], [{"dex": "classes.dex", "class": "a.b.BuildConfig",
                                                    "field": "VERSION_NAME", "type": "java.lang.String",
                                                    "value": "1.2.3", "groups": ["sdk"]}])
