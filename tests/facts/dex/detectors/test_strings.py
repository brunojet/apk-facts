import unittest

from apk_facts.facts.dex.detectors.strings import Strings, string_forms

from ..fakes import Obj, dex_with, jv, site

CFG = {"string_targets": {"dcl": ["dalvik.system.DexClassLoader"]}}


def _const(v):
    return Obj(opcode="CONST_STRING", reference=Obj(string=v))


class TestStrings(unittest.TestCase):
    def test_string_forms(self):
        f = string_forms(CFG)
        self.assertEqual(set(f), {"dalvik.system.DexClassLoader", "dalvik/system/DexClassLoader",
                                  "Ldalvik/system/DexClassLoader;"})
        self.assertEqual(f["dalvik/system/DexClassLoader"], [("dcl", "dalvik.system.DexClassLoader")])

    def test_same_class_in_two_groups_keeps_both(self):
        cfg = {"string_targets": {"dcl": ["a.B"], "loaders": ["a.B", "a.B"]}}
        self.assertEqual(string_forms(cfg)["La/B;"], [("dcl", "a.B"), ("loaders", "a.B")])
        s = Strings(cfg, jv())
        s.index("classes.dex", dex_with(strings=["a.B"]))
        s.on_instruction(site(), _const("a.B"))
        e = s.result()["strings"][0]
        self.assertEqual((e["group"], e["groups"]), ("dcl", ["dcl", "loaders"]))

    def test_groups_follow_config_order(self):
        s = Strings({"string_targets": {"z": ["a.B"], "a": ["a.B"]}}, jv())
        s.index("classes.dex", dex_with(strings=["a.B"]))
        s.on_instruction(site(), _const("a.B"))
        e = s.result()["strings"][0]
        self.assertEqual((e["group"], e["groups"]), ("z", ["z", "a"]))

    def test_index_and_instruction(self):
        d = Strings(CFG, jv())
        self.assertFalse(d.index("classes.dex", dex_with(strings=["oi", "dalvik.system"])))  # so igualdade exata
        self.assertTrue(d.index("classes.dex", dex_with(strings=["oi", "dalvik/system/DexClassLoader"])))
        s = site(cls="La/Loader;", name="carregar")
        d.on_instruction(s, _const("dalvik/system/DexClassLoader"))
        d.on_instruction(s, _const("oi"))
        [e] = d.result()["strings"]
        self.assertEqual((e["class"], e["method"], e["value"], e["target_class"], e["group"], e["count"]),
                         ("a.Loader", "carregar", "dalvik/system/DexClassLoader", "dalvik.system.DexClassLoader",
                          "dcl", 1))
        self.assertEqual(d.dex_stats("classes.dex"), {"target_strings_in_table": 1})


class TestRepeated(unittest.TestCase):
    def test_same_string_twice_in_method_counts_two(self):
        s = Strings({"string_targets": {"g": ["a.B"]}}, jv())
        s.index("classes.dex", dex_with(strings=["a.B"]))
        ins = Obj(reference=Obj(string="a.B"))
        here = site()
        s.on_instruction(here, ins)
        s.on_instruction(here, ins)
        self.assertEqual(s.result()["strings"][0]["count"], 2)
