import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

from apk_facts import cli

from . import fake_apk


def setUpModule():  # os testes chamam main() no proprio processo: os sinais do runner ficam como estao
    patcher = mock.patch.object(cli, "exit_on_signals")
    patcher.start()
    unittest.addModuleCleanup(patcher.stop)


def call(argv):
    """-> (codigo de saida, stdout, stderr) de cli.main(argv)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


def doc(ok=True, issues=()):
    status = ("partial" if issues else "complete") if ok else "error"
    return {"ok": ok, "status": status, "issues": list(issues), "seconds": 0.1,
            "error": None if ok else "RuntimeError: ruim"}


class CliCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        self.apk = fake_apk.make(os.path.join(self.tmp, "a.apk"))


class TestDoctor(CliCase):
    def test_all_ok(self):
        st = {"java": {"ok": True, "info": "java 17"}}
        with mock.patch.object(cli.locate, "doctor", return_value=st):
            code, out, _ = call(["doctor"])
        self.assertEqual((code, out.split()), (0, ["OK", "java", "java", "17"]))

    def test_missing_tool(self):
        with mock.patch.object(cli.locate, "doctor", return_value={"nm": {"ok": False, "info": "x"}}):
            code, out, _ = call(["doctor"])
        self.assertEqual(code, 4)
        self.assertTrue(out.startswith("FALTA"))


class TestRun(CliCase):
    def test_real_files_fact(self):
        out_dir = os.path.join(self.tmp, "out")
        code, _, err = call(["run", self.apk, "--out-dir", out_dir, "--only", "files"])
        self.assertEqual(code, 0)
        self.assertRegex(err, r"complete\s+files")
        with open(os.path.join(out_dir, "run.json"), encoding="utf-8") as f:
            self.assertEqual(json.load(f)["status"], "complete")
        self.assertTrue(os.path.isfile(os.path.join(out_dir, "files.json")))

    def test_fact_with_error_exits_4_and_prints_error(self):
        def fake_run(apk, sections, config, out_dir, on_done):
            on_done("files", doc(ok=False))
            return {"files": doc(ok=False)}
        with mock.patch.object(cli.runner, "run", side_effect=fake_run) as run:
            code, _, err = call(["run", self.apk, "--out-dir", self.tmp, "--crosscheck"])
        self.assertEqual(code, 4)
        self.assertIn("RuntimeError: ruim", err)
        self.assertEqual(run.call_args.args[1], list(cli.runner.DEFAULT) + ["crosscheck"])

    def test_partial_exits_5(self):
        def fake_run(apk, sections, config, out_dir, on_done):
            on_done("native_libs", doc(issues=[{"item": "lib/x.so"}]))
            return {"files": doc(), "native_libs": doc(issues=[{"item": "lib/x.so"}])}
        with mock.patch.object(cli.runner, "run", side_effect=fake_run):
            code, _, err = call(["run", self.apk, "--out-dir", self.tmp])
        self.assertEqual(code, 5)
        self.assertIn("1 item(ns) sem leitura", err)

    def test_invalid_input_exits_3_without_tools(self):
        code, _, err = call(["run", os.path.join(self.tmp, "nada.apk"), "--out-dir", self.tmp])
        self.assertEqual(code, 3)
        self.assertIn("nenhuma ferramenta rodou", err)
        self.assertIn("APK nao encontrado", err)

    def test_no_command_prints_help(self):
        code, out, _ = call([])
        self.assertEqual(code, 3)
        self.assertIn("comando", out)


class TestSingleFact(CliCase):
    def test_to_stdout(self):
        code, out, _ = call(["files", self.apk])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["section"], "files")

    def test_to_file(self):
        target = os.path.join(self.tmp, "f.json")
        code, out, _ = call(["files", self.apk, "--out", target])
        self.assertEqual((code, out), (0, ""))
        self.assertTrue(os.path.isfile(target))

    def test_fact_error_exits_4(self):
        with mock.patch.object(cli.runner, "run", return_value={"files": doc(ok=False)}):
            code, _, _ = call(["files", self.apk])
        self.assertEqual(code, 4)

    def test_invalid_input_still_emits_the_fact(self):
        code, out, err = call(["native-libs", os.path.join(self.tmp, "nada.apk")])
        self.assertEqual(code, 3)
        self.assertEqual(json.loads(out)["error_detail"]["stage"], "preflight")
        self.assertIn("APK nao encontrado", err)

    def test_out_not_writable_exits_3(self):
        code, out, err = call(["files", self.apk, "--out", self.tmp])  # --out aponta para uma pasta
        self.assertEqual((code, out), (3, ""))
        self.assertIn("arquivo de saida e uma pasta", err)

    def test_crosscheck_needs_facts_dir(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            cli.main(["crosscheck", self.apk])


class TestEntryPoints(CliCase):
    def test_dedicated_executable_exits_with_code(self):
        with mock.patch.object(sys, "argv", ["apk-facts-files", self.apk]), \
                contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as cm:
            cli.files_main()
        self.assertEqual(cm.exception.code, 0)

    def test_entry_points_turn_signals_into_exit(self):
        cli.exit_on_signals.reset_mock()
        call(["doctor"])
        with mock.patch.object(sys, "argv", ["apk-facts-files", self.apk]), \
                contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
            cli.files_main()
        self.assertEqual(cli.exit_on_signals.call_count, 2)
