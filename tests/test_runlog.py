"""Testes de runlog.py (run.json: status global da execucao)."""
import json
import os
import tempfile
import time
import unittest
from unittest import mock

from apk_facts import __version__, runlog
from apk_facts.envelope import envelope


def _summary(doc):
    return runlog._fact_summary(doc)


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
        self.assertEqual((run["status"], run["exit_code"], run["apk"]),
                         ("partial", 5, {"file": "a.apk", "sha256": "00"}))
        self.assertEqual(run["facts"]["native_libs"], {"status": "partial", "file": "native_libs.json",
                                                       "seconds": run["facts"]["native_libs"]["seconds"],
                                                       "count": 2, "issues": 1, "error": None})
        self.assertIsNotNone(run["finished_at"])

    def test_refused_and_without_out_dir(self):
        runlog.RunLog(self.dir, "a.apk", None, None, ["files"]).finish("refused", ["APK nao encontrado"])
        self.assertEqual((self.read()["status"], self.read()["problems"]), ("refused", ["APK nao encontrado"]))
        self.assertEqual(runlog.RunLog(None, "a.apk", "00", None, []).finish(), "complete")  # sem pasta: nada gravado

    def test_generator_and_config_of_each_dex_fact(self):
        log = runlog.RunLog(self.dir, "a.apk", "00", "cc", ["calls"])
        doc = envelope("calls", "a.apk", "00", {"count": 0, "observed_targets": {"config_sha256": "congelada"}},
                       time.time())
        log.add(doc)
        run = self.read()
        self.assertEqual(run["generator"], {"name": "apk-facts", "version": __version__})
        self.assertEqual(run["facts"]["calls"]["config_sha256"], "congelada")  # copia que o filho leu
        self.assertNotIn("config_sha256", _summary(fact("files")))

    def test_run_json_write_failure_does_not_stop_the_run(self):
        log = runlog.RunLog(self.dir, "a.apk", "00", None, ["files"])
        with mock.patch.object(runlog, "write", side_effect=OSError("disco cheio")):
            log.add(fact("files"))
            self.assertEqual(log.finish(), "complete")
        self.assertEqual(log.save_error, "OSError: disco cheio")
