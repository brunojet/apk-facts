import unittest

from apk_facts.facts.dex.detectors.classes import Classes

from ..fakes import Obj


class TestClasses(unittest.TestCase):
    def test_on_class(self):
        d = Classes({}, None)
        d.on_class("classes.dex", Obj(superclass="Landroid/webkit/WebView;", interfaces=["La/I;"], accessFlags=1),
                   "La/MinhaWebView;")
        d.on_class("classes2.dex", Obj(superclass=None, interfaces=[], accessFlags=0), "Ljava/lang/Object;")
        self.assertEqual(d.result()["classes"], [
            {"dex": "classes.dex", "class": "a.MinhaWebView", "superclass": "android.webkit.WebView",
             "interfaces": ["a.I"], "access_flags": 1},
            {"dex": "classes2.dex", "class": "java.lang.Object", "superclass": None, "interfaces": [],
             "access_flags": 0}])
