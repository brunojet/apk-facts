import json
import os
import tempfile
import unittest
from unittest import mock

from apk_facts import runner
from apk_facts.envelope import Extraction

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
        self.assertEqual(sorted(os.listdir(self.out)), ["files.json", "run.json"])  # nenhum temporario sobra
        with open(os.path.join(self.out, "run.json"), encoding="utf-8") as f:
            run = json.load(f)
        self.assertEqual((run["status"], run["exit_code"], run["facts"]["files"]["status"]),
                         ("complete", 0, "complete"))

    def test_error_in_one_fact_does_not_stop_the_others(self):
        with mock.patch.object(runner.SIMPLE["signature"], "extract", side_effect=RuntimeError("quebrou")):
            docs = runner.run(self.apk, ["files", "signature"])
        self.assertTrue(docs["files"]["ok"])
        self.assertEqual(docs["signature"]["error"], "RuntimeError: quebrou")
        self.assertEqual(docs["signature"]["error_detail"]["type"], "RuntimeError")

    def test_dex_runs_once_for_all_requested_dex_facts(self):
        datas = {n: {"count": 0} for n in runner.DEX}
        issues = {"strings": [{"item": "x", "reason": "over_limit"}]}
        with mock.patch.object(runner.dex, "extract", return_value=Extraction(datas, [], issues)) as extract:
            docs = runner.run(self.apk, ["calls", "strings"])
        self.assertEqual((docs["calls"]["status"], docs["strings"]["status"]), ("complete", "partial"))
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


class TestWriteFailure(RunnerCase):
    def test_write_error_becomes_error_fact_and_run_goes_on(self):
        real = runner.write

        def write(doc, path):
            if path.endswith("files.json"):
                raise OSError("disco cheio")
            real(doc, path)
        with mock.patch.object(runner, "write", side_effect=write):
            docs = runner.run(self.apk, ["files", "signature"], out_dir=self.out)
        self.assertEqual((docs["files"]["status"], docs["files"]["error_detail"]["stage"]), ("error", "write"))
        self.assertEqual(docs["files"]["error"], "OSError: disco cheio")
        self.assertIn("signature", docs)  # os outros fatos seguem
        with open(os.path.join(self.out, "run.json"), encoding="utf-8") as f:
            run = json.load(f)
        self.assertEqual((run["status"], run["exit_code"]), ("error", 4))  # nao fica em "running"

    def test_stale_temporaries_are_cleaned_at_start(self):
        stale = os.path.join(self.out, ".apkfacts-morto")
        os.makedirs(stale)
        os.utime(stale, (0, 0))
        runner.run(self.apk, ["files"], out_dir=self.out)
        self.assertFalse(os.path.exists(stale))


class TestRefuse(RunnerCase):
    def test_out_dir_not_writable_still_raises(self):
        err = runner.preflight.PreflightError(["ruim"])
        with mock.patch.object(runner, "write", side_effect=OSError("sem permissao")):
            with self.assertRaises(runner.preflight.PreflightError):
                runner._refuse(self.apk, "c.json", ["files"], self.out, err)
        self.assertEqual(len(err.docs["files"]["apk"]["sha256"]), 64)
        self.assertEqual(err.docs["files"]["status"], "refused")

    def test_refusal_writes_run_json(self):
        with self.assertRaises(runner.preflight.PreflightError):
            runner.run(os.path.join(self.tmp, "nada.apk"), ["files"], out_dir=self.out)
        with open(os.path.join(self.out, "run.json"), encoding="utf-8") as f:
            run = json.load(f)
        self.assertEqual((run["status"], run["exit_code"]), ("refused", 3))
        self.assertRegex(run["problems"][0], "APK nao encontrado")

    def test_error_fact_makes_run_error(self):
        with mock.patch.object(runner.SIMPLE["signature"], "extract", side_effect=RuntimeError("quebrou")):
            runner.run(self.apk, ["files", "signature"], out_dir=self.out)
        with open(os.path.join(self.out, "run.json"), encoding="utf-8") as f:
            run = json.load(f)
        self.assertEqual((run["status"], run["facts"]["signature"]["error"]), ("error", "RuntimeError: quebrou"))
