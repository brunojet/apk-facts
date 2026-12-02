"""Testes de runlog.py (run.json: status global da execucao)."""
import json
import os
import tempfile
import time
import unittest

from apk_facts import runlog
from apk_facts.envelope import envelope


def fact(name, **kw):
    return envelope(name, "a.apk", "00", {"count": 2}, time.time(), **kw)


class TestRunLog(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name

    def read(self):
        with open(os.path.join(self.dir, runlog.NAME), encoding="utf-8") as f:
            return json.load(f)

    def test_running_until_finished(self):
        log = runlog.RunLog(self.dir, "/x/a.apk", "00", "cc", ["files", "native_libs"])
        self.assertEqual((self.read()["status"], self.read()["exit_code"]), ("running", None))
        log.add(fact("files"))
        self.assertEqual(self.read()["status"], "running")  # morreu aqui = execucao incompleta
        log.add(fact("native_libs", issues=[{"item": "lib/x.so", "reason": "exit_code"}]))
        self.assertEqual(log.finish(), "partial")
        run = self.read()
        self.assertEqual((run["status"], run["exit_code"], run["apk"]), ("partial", 5, {"file": "a.apk", "sha256": "00"}))
        self.assertEqual(run["facts"]["native_libs"], {"status": "partial", "file": "native_libs.json",
                                                       "seconds": run["facts"]["native_libs"]["seconds"],
                                                       "count": 2, "issues": 1, "error": None})
        self.assertIsNotNone(run["finished_at"])

    def test_refused_and_without_out_dir(self):
        runlog.RunLog(self.dir, "a.apk", None, None, ["files"]).finish("refused", ["APK nao encontrado"])
        self.assertEqual((self.read()["status"], self.read()["problems"]), ("refused", ["APK nao encontrado"]))
        self.assertEqual(runlog.RunLog(None, "a.apk", "00", None, []).finish(), "complete")  # sem pasta: nada gravado
