import unittest

from apk_facts.tools import xmltree
from apk_facts.facts import manifest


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

    def test_summary_without_application_or_sdk(self):
        root, _ = xmltree.parse('<manifest package="a.b"/>')
        s = manifest._summary(root)
        self.assertEqual((s["min_sdk"], s["application"], s["components"]), (None, None, []))
