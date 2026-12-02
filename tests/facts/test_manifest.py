import unittest
from unittest import mock

from apk_facts.facts import manifest
from apk_facts.runner import Context
from apk_facts.tools import xmltree

from .. import fake_tool


class TestManifest(unittest.TestCase):
    def test_summary(self):
        xml = """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="a.b"
                   android:versionCode="7"><uses-sdk android:minSdkVersion="30"/>
                   <uses-permission android:name="android.permission.INTERNET"/>
                   <application android:debuggable="true"><service android:name=".S"/></application></manifest>"""
        root, _ = xmltree.parse(xml)
        s = manifest._summary(root)
        self.assertEqual((s["package"], s["version_code"], s["min_sdk"], s["target_sdk"]), ("a.b", "7", "30", None))
        self.assertEqual(s["uses_permissions"], ["android.permission.INTERNET"])
        self.assertEqual(s["components"][0], {"kind": "service", "name": ".S", "exported": None, "permission": None,
                                              "enabled": None, "intent_filters": 0})
        self.assertEqual(s["application"]["debuggable"], "true")

    def test_permission_without_name_is_null_at_the_end(self):
        xml = ('<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
               '<uses-permission android:name="b.P"/><uses-permission/><uses-permission android:name="a.P"/>'
               '<permission/></manifest>')
        s = manifest._summary(xmltree.parse(xml)[0])
        self.assertEqual((s["uses_permissions"], s["permissions_declared"]), (["a.P", "b.P", None], [None]))

    def test_summary_without_application_or_sdk(self):
        root, _ = xmltree.parse('<manifest package="a.b"/>')
        s = manifest._summary(root)
        self.assertEqual((s["min_sdk"], s["application"], s["components"]), (None, None, []))


class TestExtract(unittest.TestCase):
    def test_extract(self):
        xml = '<manifest package="a.b"><application/>\x01</manifest>'
        tool = fake_tool.make("apkanalyzer", [{"when": "manifest print", "stdout": xml}])
        with mock.patch.object(manifest.locate, "apkanalyzer", return_value=tool):
            res = manifest.extract(Context("a.apk", "00", "cfg.json"))
        data, tools = res.data, res.tools
        self.assertEqual(data["summary"]["package"], "a.b")
        self.assertEqual(data["invalid_xml_chars_replaced"], 1)
        self.assertEqual(data["tree"]["tag"], "manifest")
        self.assertEqual(tools[0]["name"], "apkanalyzer")
