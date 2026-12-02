import unittest

from apk_facts.tools.xmltree import attr, parse, to_tree


class TestTree(unittest.TestCase):
    def test_tags_attrs_namespaces(self):
        root, _ = parse('<m xmlns:android="http://schemas.android.com/apk/res/android" xmlns:o="urn:outro" '
                        'android:a="1" o:b="2" c="3"><x/></m>')
        t = to_tree(root)
        self.assertEqual(t["attrs"], {"android:a": "1", "{urn:outro}:b": "2", "c": "3"})
        self.assertEqual(t["children"], [{"tag": "x", "attrs": {}}])

    def test_text_kept(self):
        root, _ = parse('<domain-config>\n  <domain includeSubdomains="true">exemplo.com</domain>\n</domain-config>')
        t = to_tree(root)
        self.assertNotIn("text", t)  # so espaco em branco
        self.assertEqual(t["children"][0], {"tag": "domain", "attrs": {"includeSubdomains": "true"},
                                            "text": "exemplo.com"})

    def test_deep_tree_without_recursion(self):
        root, _ = parse("<a>" * 250 + "</a>" * 250, max_depth=300)  # to_tree em si nao tem limite
        node, depth = to_tree(root), 1
        while "children" in node:
            node, depth = node["children"][0], depth + 1
        self.assertEqual(depth, 250)

    def test_attr(self):
        root, _ = parse('<m xmlns:android="http://schemas.android.com/apk/res/android" android:v="7"/>')
        self.assertEqual(attr(root, "v"), "7")
        self.assertIsNone(attr(root, "ausente"))
        self.assertIsNone(attr(None, "v"))
