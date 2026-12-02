import unittest

from apk_facts.facts.dex.detectors.calls import Calls, superclass_chain

from ..fakes import Obj, dex_with, jv, method_ref, site

CFG = {"call_targets": {
    "dcl": {"methods": {"dalvik.system.DexClassLoader": ["<init>"]}},
    "webview": {"methods": {"android.webkit.WebView": ["loadUrl"]}},
    "sdk": {"class_prefixes": ["com.pay."]}}}


def _calls():
    c = Calls(CFG, jv())
    c.on_class("classes.dex", Obj(superclass="Landroid/webkit/WebView;"), "La/MinhaWebView;")
    c.on_class("classes.dex", Obj(superclass="Ljava/lang/Object;"), "La/App;")
    return c


def _invoke(ref):
    return Obj(opcode="INVOKE_VIRTUAL", reference=Obj(str(ref)))


class TestCalls(unittest.TestCase):
    def test_superclass_chain(self):
        supers = {"La/RNC;": "La/Base;", "La/Base;": "Landroid/webkit/WebView;", "La/Loop;": "La/Loop2;",
                  "La/Loop2;": "La/Loop;"}
        self.assertEqual(superclass_chain("La/RNC;", supers), ["La/RNC;", "La/Base;", "Landroid/webkit/WebView;"])
        self.assertEqual(superclass_chain("La/Loop;", supers), ["La/Loop;", "La/Loop2;"])  # ciclo nao trava

    def test_index_matches_three_ways(self):
        c = _calls()
        refs = [method_ref("Ldalvik/system/DexClassLoader;", "<init>"),
                method_ref("Lcom/pay/Sdk;", "pay"),
                method_ref("La/MinhaWebView;", "loadUrl", "(Ljava/lang/String;)V"),
                method_ref("La/MinhaWebView;", "<init>"),  # construtor de subclasse: nao casa
                method_ref("Ljava/lang/String;", "length")]
        self.assertTrue(c.index("classes.dex", dex_with(refs)))
        matches = {k.split("->")[0]: [h[1] for h in v] for k, v in c.wanted.items()}
        self.assertEqual(matches, {"Ldalvik/system/DexClassLoader;": ["class"], "Lcom/pay/Sdk;": ["class_prefix"],
                                   "La/MinhaWebView;": ["subclass_of_target"]})
        self.assertEqual(c.dex_stats("classes.dex"), {"target_references_in_table": 3})

    def test_index_false_when_table_has_no_target(self):
        c = _calls()
        self.assertFalse(c.index("classes.dex", dex_with([method_ref("Ljava/lang/String;", "length")])))

    def test_on_instruction_counts_per_caller(self):
        c = _calls()
        ref = method_ref("La/MinhaWebView;", "loadUrl", "(Ljava/lang/String;)V")
        c.index("classes.dex", dex_with([ref]))
        s = site(cls="La/App;", name="abrir")
        c.on_instruction(s, _invoke(ref))
        c.on_instruction(s, _invoke(ref))
        c.on_instruction(s, _invoke(method_ref("Ljava/lang/String;", "length")))  # fora do indice: ignorado
        [e] = c.result()["calls"]
        self.assertEqual((e["caller_class"], e["caller_method"], e["caller_proto"], e["count"]),
                         ("a.App", "abrir", "()V", 2))
        self.assertEqual((e["callee_class"], e["callee_method"]), ("a.MinhaWebView", "loadUrl"))
        self.assertEqual(e["targets"], [{"group": "webview", "match": "subclass_of_target",
                                         "target_class": "android.webkit.WebView",
                                         "superclass_chain": ["a.MinhaWebView", "android.webkit.WebView"]}])


class TestTarget(unittest.TestCase):
    def test_with_and_without_chain(self):
        from apk_facts.facts.dex.detectors.calls import _target
        self.assertEqual(_target(("g", "class", "La/B;")), {"group": "g", "match": "class", "target_class": "a.B"})
        self.assertEqual(_target(("g", "subclass_of_target", "La/B;", ["x.Y", "a.B"]))["superclass_chain"],
                         ["x.Y", "a.B"])
