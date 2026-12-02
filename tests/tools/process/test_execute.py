import os
import sys
import unittest
from unittest import mock

from apk_facts.tools import process
from apk_facts.tools.android.locate import Tool
from apk_facts.tools.process import execute


def py(code):
    return Tool("py", [sys.executable, "-c", code])


class TestRun(unittest.TestCase):
    def test_ok_and_peak(self):
        r = process.run(py("print('oi')"), [])
        self.assertEqual(r.stdout.strip(), "oi")
        self.assertIsInstance(r.peak_rss_mb, int)  # Linux, macOS e Windows
        self.assertGreater(r.peak_rss_mb, 0)

    def test_exit_code_is_error(self):
        code = "import sys; print('saida'); sys.stderr.write('linha 1\\nfalhou feio\\n'); sys.exit(2)"
        with self.assertRaises(process.ToolError) as cm:
            process.run(py(code), [])
        d = cm.exception.detail()
        self.assertEqual((d["tool"], d["reason"], d["returncode"]), ("py", "exit_code", 2))
        self.assertEqual((d["stdout_tail"], d["stderr_tail"]), ("saida", "linha 1\nfalhou feio"))
        self.assertTrue(d["message"].endswith("codigo 2: falhou feio"))  # ultima linha util no resumo
        self.assertEqual(process.run(py("import sys; sys.exit(2)"), [], check=False).returncode, 2)

    def test_timeout(self):
        with self.assertRaisesRegex(process.ToolError, "tempo limite") as cm:
            process.run(py("import time; print('comecou', flush=True); time.sleep(30)"), [], timeout=1)
        d = cm.exception.detail()
        self.assertEqual((d["reason"], d["stdout_tail"]), ("timeout", "comecou"))

    def test_output_limit(self):
        with self.assertRaisesRegex(process.ToolError, "saida \\(stdout \\+ stderr\\) acima") as cm:
            process.run(py("import sys\nwhile True: sys.stdout.write('x'*65536)"), [], max_output=1 << 20)
        self.assertEqual(cm.exception.reason, "output_limit")
        self.assertLessEqual(len(cm.exception.stdout_tail), execute.TAIL_CHARS)

    def test_stderr_flood_is_limited_too(self):
        with self.assertRaises(process.ToolError) as cm:
            process.run(py("import sys\nwhile True: sys.stderr.write('e'*65536)"), [], max_output=1 << 20)
        self.assertEqual(cm.exception.reason, "output_limit")
        self.assertLessEqual(len(cm.exception.stderr_tail), execute.TAIL_CHARS)

    def test_many_short_runs(self):
        """Muitas execucoes curtas seguidas: o vigia e a espera nunca disputam o mesmo processo."""
        for i in range(25):
            self.assertEqual(process.run(py(f"print({i})"), []).stdout.strip(), str(i))


class TestTail(unittest.TestCase):
    def test_short_text_is_kept(self):
        self.assertEqual(execute.tail("a\nb\n"), "a\nb")

    def test_cut_at_line_boundary(self):
        text = "\n".join(f"linha {i:03}" for i in range(100))
        t = execute.tail(text, limit=40)
        self.assertTrue(t.startswith("linha "))
        self.assertTrue(t.endswith("linha 099"))
        self.assertLessEqual(len(t), 40)

    def test_single_huge_line(self):
        self.assertEqual(execute.tail("x" * 100, limit=10), "x" * 10)

    def test_last_line(self):
        self.assertEqual(execute.last_line("Traceback\n  ...\nValueError: ruim\n\n"), "ValueError: ruim")


class TestSettings(unittest.TestCase):
    def test_defaults_and_env(self):
        with mock.patch.dict(os.environ, {"APK_FACTS_TIMEOUT": "60", "APK_FACTS_MAX_OUTPUT_MB": "2"}):
            self.assertEqual((process.default_timeout(), process.default_max_output()), (60, 2 * 1024 * 1024))
        with mock.patch.dict(os.environ, {"APK_FACTS_TIMEOUT": "5m"}):
            with self.assertRaisesRegex(ValueError, "APK_FACTS_TIMEOUT invalido"):
                process.run(py("pass"), [])
