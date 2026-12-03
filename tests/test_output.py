"""Testes de output.py (gravacao atomica dos JSON)."""
import json
import os
import tempfile
import unittest

from apk_facts import output


class TestWrite(unittest.TestCase):
    def test_writes_and_leaves_only_the_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "sub", "x.json")
            output.write({"a": "ç"}, target)
            output.write({"a": 2}, target)  # sobrescreve
            with open(target, encoding="utf-8") as f:
                self.assertEqual(json.load(f), {"a": 2})
            self.assertEqual(os.listdir(os.path.dirname(target)), ["x.json"])

    def test_failed_write_leaves_no_temporary(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "x.json")
            with self.assertRaises(TypeError):
                output.write({"nao": object()}, target)  # nao serializavel
            self.assertEqual(os.listdir(tmp), [])


class TestCleanStale(unittest.TestCase):
    def test_removes_only_old_temporaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in (".apkfacts-velho", ".apkfacts-novo", "outra"):
                os.makedirs(os.path.join(tmp, name))
            os.utime(os.path.join(tmp, ".apkfacts-velho"), (0, 0))
            os.utime(os.path.join(tmp, "outra"), (0, 0))
            output.clean_stale(tmp)
            self.assertEqual(sorted(os.listdir(tmp)), [".apkfacts-novo", "outra"])  # recente pode ser de outra execucao
            output.clean_stale(os.path.join(tmp, "nao-existe"))  # sem pasta: nada a fazer
