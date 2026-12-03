"""ChildProcess nos dois sistemas: nenhum neto fica rodando, em nenhum caminho de saida."""
import os
import sys
import tempfile
import time
import unittest

from apk_facts.tools import process
from apk_facts.tools.android.locate import Tool
from apk_facts.tools.process import ChildProcess

# o filho cria um neto que dorme 60 s, grava o PID do neto e entao dorme (ou sai, se argv[2] == "sai")
SPAWNER = """
import subprocess, sys, time
p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
with open(sys.argv[1], "w") as f:
    f.write(str(p.pid))
if sys.argv[2] != "sai":
    time.sleep(60)
"""


def alive(pid):
    if os.name == "nt":
        import ctypes
        k32 = ctypes.WinDLL("kernel32")
        h = k32.OpenProcess(0x1000, False, pid)  # QUERY_LIMITED_INFORMATION
        if not h:
            return False
        code = ctypes.c_ulong()
        k32.GetExitCodeProcess(h, ctypes.byref(code))
        k32.CloseHandle(h)
        return code.value == 259  # STILL_ACTIVE
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    try:  # zumbi recolhido pelo init ainda responde por um instante
        with open(f"/proc/{pid}/stat") as f:
            return f.read().split(")")[-1].split()[0] != "Z"
    except OSError:
        return True


def store_python():
    """Python da Microsoft Store: o interpretador real nasce fora do Job do pai."""
    base = getattr(sys, "_base_executable", sys.executable)
    return os.name == "nt" and "WindowsApps" in os.path.realpath(base)


def wait_dead(pid, seconds=5):
    end = time.time() + seconds
    while time.time() < end:
        if not alive(pid):
            return True
        time.sleep(0.1)
    return False


class TestChildProcess(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.pidfile = os.path.join(self.tmp.name, "neto.pid")

    def tearDown(self):
        self.tmp.cleanup()

    def argv(self, mode):
        return [sys.executable, "-c", SPAWNER, self.pidfile, mode]

    def grandchild(self):
        end = time.time() + 10
        while time.time() < end:
            if os.path.exists(self.pidfile) and os.path.getsize(self.pidfile):
                with open(self.pidfile) as f:
                    return int(f.read())
            time.sleep(0.05)
        self.fail("o filho nao gravou o PID do neto")

    def test_timeout_kills_grandchild(self):
        with self.assertRaisesRegex(process.ToolError, "tempo limite"):
            process.run(Tool("spawner", self.argv("dorme")), [], timeout=3)
        self.assertTrue(wait_dead(self.grandchild()), "neto continuou rodando depois do timeout")

    @unittest.skipIf(store_python(), "Python da Store: o neto nasce fora do Job e o pai intermediario ja morreu "
                                     "(limite documentado em process/_windows.py); "
                                     "coberto por test_windows_orphan_swept_by_job")
    def test_orphan_swept_after_normal_exit(self):
        r = process.run(Tool("spawner", self.argv("sai")), [])
        self.assertEqual(r.returncode, 0)
        self.assertTrue(wait_dead(self.grandchild()), "neto orfao continuou rodando depois do fim do filho")

    def test_error_in_caller_kills_tree(self):
        with self.assertRaises(KeyboardInterrupt):
            with ChildProcess(self.argv("dorme")) as c:
                neto = self.grandchild()
                raise KeyboardInterrupt  # como um Ctrl+C durante a espera
        self.assertTrue(wait_dead(c.pid), "filho continuou rodando")
        self.assertTrue(wait_dead(neto), "neto continuou rodando")

    def test_kill_after_exit_is_harmless(self):
        with ChildProcess([sys.executable, "-c", "pass"]) as c:
            self.assertEqual(c.wait(), 0)
            c.kill()  # depois do fim: nao faz nada, nao atinge outro processo
            self.assertEqual(c.wait(), 0)

    @unittest.skipUnless(os.name == "nt", "Windows")
    def test_windows_orphan_swept_by_job(self):
        """cmd inicia um ping em segundo plano e sai; o ping (orfao) morre na varredura do fim."""
        from apk_facts.tools.process import _windows
        with ChildProcess(["cmd", "/c", "start /b ping -n 60 127.0.0.1 > nul"]) as c:
            time.sleep(1.5)
            orphans = _windows._children_by_parent().get(c.pid, [])
            self.assertTrue(orphans, "o ping nao foi iniciado")
            c.wait()
        for pid in orphans:
            self.assertTrue(wait_dead(pid), f"orfao {pid} continuou rodando")
