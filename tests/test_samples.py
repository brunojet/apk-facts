"""Ponta a ponta com APKs reais: precisa de APK_SAMPLES_DIR e das ferramentas do SDK."""
import json
import os
import tempfile
import unittest
from unittest import mock

SAMPLES = os.environ.get("APK_SAMPLES_DIR")


def _expectations():
    path = os.environ.get("APK_FACTS_EXPECTATIONS") or (os.path.join(SAMPLES, "expectations.json") if SAMPLES else None)
    if path and os.path.isfile(path):
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    return None


def _flat_calls(doc):
    """Cada chamada com os campos do alvo achatados (group, match, chain_last) para comparar com expectativas."""
    for c in doc["data"]["calls"]:
        for t in c["targets"]:
            yield dict(c, group=t["group"], match=t["match"],
                       chain_last=(t.get("superclass_chain") or [None])[-1])


def _matches(item, exp):
    for k, v in exp.items():
        if k.endswith("_prefix"):
            if not str(item.get(k[:-7], "")).startswith(v):
                return False
        elif item.get(k) != v:
            return False
    return True


@unittest.skipUnless(SAMPLES, "APK_SAMPLES_DIR nao definido")
class TestSamples(unittest.TestCase):
    """Roda todos os fatos em cada APK de APK_SAMPLES_DIR. Verificacoes genericas sempre; verificacoes
    especificas vem de um arquivo LOCAL (APK_SAMPLES_DIR/expectations.json ou APK_FACTS_EXPECTATIONS),
    que nao faz parte do projeto."""
    docs = {}

    @classmethod
    def setUpClass(cls):
        from apk_facts import runner
        cls.config = os.environ.get("APK_FACTS_CONFIG")
        cls.tmp = tempfile.TemporaryDirectory()
        cls.apks = sorted(n for n in os.listdir(SAMPLES) if n.endswith(".apk"))
        for apk in cls.apks:
            cls.docs[apk] = runner.run(os.path.join(SAMPLES, apk), list(runner.DEFAULT) + ["crosscheck"],
                                       cls.config, out_dir=os.path.join(cls.tmp.name, apk))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_all_ok_and_envelope(self):
        self.assertTrue(self.apks)
        for apk, docs in self.docs.items():
            for name, d in docs.items():
                self.assertTrue(d["ok"], f"{apk} {name}: {d['error']}")
                self.assertEqual((d["schema"], d["status"]), ("apk-facts/4", "complete"))
                self.assertEqual(d["section"], name)
                json.dumps(d)

    def test_crosscheck_no_divergence(self):
        for apk, docs in self.docs.items():
            d = docs["crosscheck"]["data"]
            self.assertEqual((d["referenced_without_call"], d["call_without_reference"]), ([], []), apk)

    def test_native_libs_names(self):
        for apk, docs in self.docs.items():
            for lb in docs["native_libs"]["data"]["libraries"]:
                self.assertEqual(lb["readelf"]["FileSummary"]["File"], lb["name"], apk)

    def test_no_hash_field(self):
        for apk, docs in self.docs.items():
            for c in docs["calls"]["data"]["calls"]:
                self.assertNotIn("caller_body_sha256", c)

    def test_expectations(self):
        exps = _expectations()
        if not exps:
            self.skipTest("sem expectations.json local")
        for apk, exp in exps.items():
            self.assertIn(apk, self.docs, f"{apk} nao esta em APK_SAMPLES_DIR")
            docs = self.docs[apk]
            with self.subTest(apk=apk):
                calls = list(_flat_calls(docs["calls"]))
                for want in exp.get("calls", []):
                    self.assertTrue(any(_matches(c, want) for c in calls), f"chamada esperada: {want}")
                arrays = docs["byte_arrays"]["data"]["arrays"]
                for want in exp.get("byte_array_urls_prefix", []):
                    self.assertTrue(any(u.startswith(want) for a in arrays for u in a["urls"]), want)
                consts = docs["constants"]["data"]["constants"]
                for want in exp.get("constants", []):
                    self.assertTrue(any(_matches(c, want) for c in consts), f"constante esperada: {want}")
                if "strings_count" in exp:
                    self.assertEqual(docs["strings"]["data"]["count"], exp["strings_count"])
                if "manifest_package" in exp:
                    self.assertEqual(docs["manifest"]["data"]["summary"]["package"], exp["manifest_package"])
                if "certificate_sha256" in exp:
                    self.assertEqual(docs["signature"]["data"]["signers"][0]["certificate SHA-256 digest"],
                                     exp["certificate_sha256"])
                for scheme in exp.get("schemes_verified", []):
                    self.assertTrue(docs["signature"]["data"]["schemes"][scheme]["verified"], scheme)

    def test_heap_exhaustion_is_error(self):
        from apk_facts import runner
        biggest = max(self.apks, key=lambda n: os.path.getsize(os.path.join(SAMPLES, n)))
        with mock.patch.dict(os.environ, {"APK_FACTS_JVM_XMX": "24m"}):
            d = runner.run(os.path.join(SAMPLES, biggest), ["calls"])["calls"]
        self.assertFalse(d["ok"])
        self.assertIn("OutOfMemoryError", d["error"])
        self.assertIsNone(d["data"])
