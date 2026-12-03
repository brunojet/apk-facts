"""Testes de tools/dexlib2/indexed.py (TableIndexed e SiteCounter)."""
import unittest

from apk_facts.tools.dexlib2.indexed import SiteCounter, TableIndexed

from .fakes import site


class Words(TableIndexed):
    STAT_KEY = "words_in_table"

    def find_in_table(self, dexfile):
        return {w: w.upper() for w in dexfile if w.startswith("a")}


class TestTableIndexed(unittest.TestCase):
    def test_subclass_must_say_what_to_find(self):
        with self.assertRaises(TypeError):
            TableIndexed()  # abstrata: sem find_in_table

    def test_subclass_must_name_its_stat(self):
        class NoStat(TableIndexed):
            def find_in_table(self, dexfile):
                return {}
        with self.assertRaisesRegex(TypeError, "STAT_KEY"):
            NoStat()

    def test_index_keeps_wanted_of_current_dex_and_counts(self):
        d = Words()
        self.assertTrue(d.index("classes.dex", ["ab", "ac", "b"]))
        self.assertEqual(d.wanted, {"ab": "AB", "ac": "AC"})
        self.assertFalse(d.index("classes2.dex", ["b"]))  # sem alvo: sem loop de instrucoes
        self.assertEqual(d.wanted, {})
        self.assertEqual((d.dex_stats("classes.dex"), d.dex_stats("classes2.dex"), d.dex_stats("outra.dex")),
                         ({"words_in_table": 2}, {"words_in_table": 0}, {"words_in_table": 0}))


class TestSiteCounter(unittest.TestCase):
    def test_counts_per_site_and_value(self):
        c, made = SiteCounter(), []

        def entry(value):
            made.append(value)
            return {"value": value}
        here, other = site(name="a"), site(name="b")
        for s, v in ((here, "x"), (here, "x"), (here, "y"), (other, "x")):
            c.add(s, v, lambda v=v: entry(v))
        self.assertEqual(made, ["x", "y", "x"])  # achado montado so na primeira ocorrencia
        self.assertEqual([(e["value"], e["count"]) for e in c.entries(lambda e: (e["value"], e["count"]))],
                         [("x", 1), ("x", 2), ("y", 1)])
