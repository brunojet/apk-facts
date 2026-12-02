import unittest

from apk_facts.facts.dex.targets import config_problems, desc_of, java_name, load_targets


class TestTargets(unittest.TestCase):
    def test_load_targets(self):
        meth, pref, names = load_targets({"call_targets": {
            "w": {"methods": {"android.webkit.WebView": ["addJavascriptInterface", "<init>"]}},
            "pos": {"class_prefixes": ["com.example.pos."]}}})
        self.assertEqual(meth["Landroid/webkit/WebView;"]["addJavascriptInterface"], ["w"])
        self.assertEqual(pref, [("Lcom/example/pos/", "pos")])
        self.assertNotIn("<init>", names)  # construtor nao casa por subclasse

    def test_names(self):
        self.assertEqual(java_name("La/b/C;"), "a.b.C")
        self.assertEqual(java_name("[I"), "[I")
        self.assertEqual(desc_of("a.b.C"), "La/b/C;")


class TestConfigProblems(unittest.TestCase):
    def test_package_config_is_valid(self):
        import json
        import os
        import apk_facts
        path = os.path.join(os.path.dirname(apk_facts.__file__), "data", "targets.json")
        with open(path, encoding="utf-8") as f:
            self.assertEqual(config_problems(json.load(f)), [])

    def test_minimal(self):
        self.assertEqual(config_problems({"call_targets": {}}), [])

    def test_errors(self):
        bad = config_problems({"api_level": "30", "call_targets": {"g": {"methods": {"a.B": "x"}}},
                               "string_targets": {"g": "a.B"}, "constant_targets": {"g": {"class_prefixes": "a."}},
                               "byte_arrays": {"hex_max_bytes": -1}})
        self.assertEqual(len(bad), 5)
        self.assertTrue(any("api_level" in b for b in bad))

    def test_not_object_and_missing_calls(self):
        self.assertEqual(config_problems([]), ["configuracao deve ser um objeto JSON"])
        self.assertRegex(config_problems({})[0], "call_targets e obrigatorio")


class TestCallGroup(unittest.TestCase):
    def test_group_must_be_object_and_prefixes_list(self):
        bad = config_problems({"call_targets": {"a": [], "b": {"class_prefixes": "x."}}})
        self.assertEqual(bad, ["call_targets.a deve ser objeto", "call_targets.b.class_prefixes deve ser lista de textos"])
