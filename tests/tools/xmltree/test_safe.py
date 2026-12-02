"""parse() com XML hostil: o resultado nao depende da versao do expat."""
import unittest

from apk_facts.tools.xmltree import XmlError, parse

BILLION_LAUGHS = ('<!DOCTYPE r [<!ENTITY a "aaaaaaaaaa">'
                  + "".join(f'<!ENTITY {chr(98 + i)} "' + ("&" + chr(97 + i) + ";") * 10 + '">' for i in range(8))
                  + ']><r>&i;</r>')


class TestSafe(unittest.TestCase):
    def test_valid(self):
        root, rep = parse('<r a="1"><c/></r>')
        self.assertEqual((root.tag, root.get("a"), rep), ("r", "1", {"invalid_chars_replaced": 0}))

    def test_dtd_and_entities_refused(self):
        for xml in (BILLION_LAUGHS,
                    '<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>',
                    '<!doctype r><r/>'):
            with self.assertRaisesRegex(XmlError, "DTD"):
                parse(xml)

    def test_invalid_chars_replaced_and_counted(self):
        root, rep = parse('<r a="x\x01y" b="&#1;&#x2;&#65;">t\x0b</r>')
        self.assertEqual(root.get("a"), "x�y")
        self.assertEqual(root.get("b"), "��A")  # &#65; = A e valido
        self.assertEqual(root.text, "t�")
        self.assertEqual(rep["invalid_chars_replaced"], 4)

    def test_depth_limit(self):
        parse("<a>" * 10 + "</a>" * 10, max_depth=10)
        with self.assertRaisesRegex(XmlError, "profundidade"):
            parse("<a>" * 11 + "</a>" * 11, max_depth=10)
        with self.assertRaisesRegex(XmlError, "profundidade"):
            parse("<a>" * 5000 + "</a>" * 5000)

    def test_malformed_is_xml_error(self):
        with self.assertRaisesRegex(XmlError, "XML invalido"):
            parse("<r><c></r>")

    def test_default_depth_is_64(self):
        parse("<a>" * 64 + "</a>" * 64)
        with self.assertRaisesRegex(XmlError, "acima de 64"):
            parse("<a>" * 65 + "</a>" * 65)


class TestBadReference(unittest.TestCase):
    def test_reference_too_big_is_replaced(self):
        root, report = parse("<a>x&#99999999999;y</a>")
        self.assertEqual((root.text, report["invalid_chars_replaced"]), ("x\ufffdy", 1))
