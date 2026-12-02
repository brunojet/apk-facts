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

    def test_crosscheck_with_calls_in_same_run_needs_nothing(self):
        self.assertEqual(preflight.problems(self.apk, self.cfg, ["calls", "crosscheck"]), [])

    def test_crosscheck_finds_calls_json_in_facts_dir(self):
        facts = os.path.join(self.tmp.name, "fatos")
        os.makedirs(facts)
        open(os.path.join(facts, "calls.json"), "w").close()
        self.assertEqual(preflight.problems(self.apk, self.cfg, ["crosscheck"], facts_dir=facts), [])
