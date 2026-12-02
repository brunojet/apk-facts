import json
import os
import tempfile
import unittest
from unittest import mock

from apk_facts import runner

from . import fake_apk


class RunnerCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        self.apk = fake_apk.make(os.path.join(self.tmp, "a.apk"))
        self.out = os.path.join(self.tmp, "out")


class TestRun(RunnerCase):
    def test_unknown_fact(self):
        with self.assertRaisesRegex(ValueError, "fatos desconhecidos"):
            runner.run(self.apk, ["nada"])

    def test_files_written_and_reported(self):
        seen = []
        docs = runner.run(self.apk, ["files"], out_dir=self.out, on_done=lambda n, d: seen.append(n))
        self.assertEqual(seen, ["files"])
        with open(os.path.join(self.out, "files.json"), encoding="utf-8") as f:
            self.assertEqual(json.load(f), docs["files"])
        self.assertTrue(docs["files"]["ok"])
        self.assertEqual(os.listdir(self.out), ["files.json"])  # nenhum temporario sobra

    def test_error_in_one_fact_does_not_stop_the_others(self):
        with mock.patch.object(runner.SIMPLE["signature"], "extract", side_effect=RuntimeError("quebrou")):
            docs = runner.run(self.apk, ["files", "signature"])
        self.assertTrue(docs["files"]["ok"])
        self.assertEqual(docs["signature"]["error"], "RuntimeError: quebrou")
        self.assertEqual(docs["signature"]["error_detail"]["type"], "RuntimeError")

    def test_dex_runs_once_for_all_requested_dex_facts(self):
        datas = {n: {"count": 0} for n in runner.DEX}
        with mock.patch.object(runner.dex, "extract", return_value=(datas, [])) as extract:
            docs = runner.run(self.apk, ["calls", "strings"])
        self.assertEqual(extract.call_count, 1)
        self.assertEqual(extract.call_args.args[0].sections, ["calls", "strings"])
        self.assertEqual(sorted(docs), ["calls", "strings"])

    def test_dex_error_goes_to_every_dex_fact(self):
        with mock.patch.object(runner.dex, "extract", side_effect=OSError("sem jvm")):
            docs = runner.run(self.apk, ["calls", "classes"])
        self.assertEqual({d["error"] for d in docs.values()}, {"OSError: sem jvm"})

    def test_limits_of_each_kind(self):
        self.assertTrue(runner._limits("calls"))
        self.assertTrue(runner._limits("crosscheck"))
        self.assertEqual(runner._limits("files"), [])


class TestRefuse(RunnerCase):
    def test_out_dir_not_writable_still_raises(self):
        err = runner.preflight.PreflightError(["ruim"])
        with mock.patch.object(runner, "write", side_effect=OSError("sem permissao")):
            with self.assertRaises(runner.preflight.PreflightError):
                runner._refuse(self.apk, ["files"], self.out, err)
        self.assertEqual(len(err.docs["files"]["apk"]["sha256"]), 64)


class TestWrite(unittest.TestCase):
    def test_failed_write_leaves_no_temporary(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "x.json")
            with self.assertRaises(TypeError):
                runner.write({"nao": object()}, target)  # nao serializavel
            self.assertEqual(os.listdir(tmp), [])
