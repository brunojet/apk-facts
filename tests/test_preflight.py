import json
import os
import tempfile
import unittest
import zipfile

from apk_facts import preflight, runner
from unittest import mock


class TestPreflight(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.apk = os.path.join(self.tmp.name, "a.apk")
        with zipfile.ZipFile(self.apk, "w") as z:
            z.writestr("AndroidManifest.xml", b"x")
        self.cfg = os.path.join(self.tmp.name, "c.json")
        self.write_cfg({"call_targets": {}})

    def write_cfg(self, obj, raw=None):
        with open(self.cfg, "w", encoding="utf-8") as f:
            f.write(raw if raw is not None else json.dumps(obj))

    def test_ok(self):
        self.assertEqual(preflight.problems(self.apk, self.cfg, ["files"], out_dir=self.tmp.name), [])

    def test_config_not_json(self):
        self.write_cfg(None, raw="{nao e json")
        self.assertRegex(preflight.problems(self.apk, self.cfg, ["files"])[0], "nao e JSON valido")

    def test_config_missing(self):
        self.assertRegex(preflight.problems(self.apk, self.cfg + ".x", ["files"])[0], "nao encontrada")

    def test_out_dir_is_a_file(self):
        self.assertRegex(preflight.problems(self.apk, self.cfg, ["files"], out_dir=self.apk)[0], "nao e pasta")

    def test_crosscheck_without_calls(self):
        self.assertRegex(preflight.problems(self.apk, self.cfg, ["crosscheck"], facts_dir=self.tmp.name)[0],
                         "calls.json")

    def test_runner_refuses_and_writes_every_fact(self):
        out = os.path.join(self.tmp.name, "out")
        missing = os.path.join(self.tmp.name, "nada.apk")
        with self.assertRaises(preflight.PreflightError) as cm:
            runner.run(missing, ["files", "calls"], self.cfg, out_dir=out)
        self.assertEqual(sorted(cm.exception.docs), ["calls", "files"])
        with open(os.path.join(out, "calls.json"), encoding="utf-8") as f:
            doc = json.load(f)
        self.assertFalse(doc["ok"])
        self.assertEqual(doc["error_detail"]["stage"], "preflight")
        self.assertRegex(doc["error_detail"]["problems"][0], "nao encontrado")
        self.assertIsNone(doc["apk"]["sha256"])


class TestPreflightEdges(TestPreflight):
    def test_config_not_utf8(self):
        with open(self.cfg, "wb") as f:
            f.write(b"\xff\xfe{")
        self.assertRegex(preflight.problems(self.apk, self.cfg, ["files"])[0], "configuracao ilegivel")

    def test_out_dir_without_permission(self):
        with mock.patch.object(preflight.os, "makedirs", side_effect=PermissionError(13, "Acesso negado")):
            found = preflight.problems(self.apk, self.cfg, ["files"], out_dir=os.path.join(self.tmp.name, "novo"))
        self.assertRegex(found[0], "sem permissao de escrita.*Acesso negado")

    def test_crosscheck_with_calls_needs_out_dir(self):
        found = preflight.problems(self.apk, self.cfg, ["calls", "crosscheck"])
        self.assertRegex(found[0], "precisa de pasta de saida")
        self.assertEqual(preflight.problems(self.apk, self.cfg, ["calls", "crosscheck"], out_dir=self.tmp.name), [])

    def test_calls_dir_prefers_fresh_calls(self):
        self.assertEqual(preflight.calls_dir(["calls", "crosscheck"], "saida", "antigos"), "saida")
        self.assertEqual(preflight.calls_dir(["crosscheck"], "saida", "antigos"), "antigos")
        self.assertEqual(preflight.calls_dir(["crosscheck"], "saida"), "saida")

    def test_invalid_settings(self):
        with mock.patch.dict(os.environ, {"APK_FACTS_TIMEOUT": "5m", "APK_FACTS_JVM_XMX": "muito"}):
            found = preflight.problems(self.apk, self.cfg, ["manifest"])
            only_zip = preflight.problems(self.apk, self.cfg, ["files"])
            no_jvm = preflight.problems(self.apk, self.cfg, ["native_libs"])
        self.assertEqual(len(found), 2)
        self.assertRegex(found[0], "APK_FACTS_JVM_XMX")
        self.assertRegex(found[1], "APK_FACTS_TIMEOUT invalido: '5m'")
        self.assertEqual(only_zip, [])  # files nao roda ferramenta externa
        self.assertEqual(len(no_jvm), 1)  # native_libs roda llvm (timeout), sem JVM
        self.assertRegex(no_jvm[0], "APK_FACTS_TIMEOUT")

    def test_out_file(self):
        found = preflight.problems(self.apk, self.cfg, ["files"], out_file=self.tmp.name)
        self.assertRegex(found[0], "e uma pasta")
        ok = os.path.join(self.tmp.name, "novo", "files.json")
        self.assertEqual(preflight.problems(self.apk, self.cfg, ["files"], out_file=ok), [])

    def test_crosscheck_finds_calls_json_in_facts_dir(self):
        facts = os.path.join(self.tmp.name, "fatos")
        os.makedirs(facts)
        open(os.path.join(facts, "calls.json"), "w").close()
        self.assertEqual(preflight.problems(self.apk, self.cfg, ["crosscheck"], facts_dir=facts), [])
