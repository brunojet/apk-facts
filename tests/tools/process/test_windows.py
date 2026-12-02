"""Testes de tools/process/_windows.py: caminhos de erro da API do Windows, com o kernel32 simulado.

O caminho feliz (processo real, Job Object, arvore real) fica em test_execute.py."""
import os
import unittest
from types import SimpleNamespace
from unittest import mock

if os.name == "nt":
    from apk_facts.tools.process import _windows as w


def kernel32(**returns):
    """kernel32 falso: cada funcao devolve um valor verdadeiro, salvo as indicadas em `returns`."""
    k32 = mock.MagicMock()
    for name, value in returns.items():
        getattr(k32, name).return_value = value
    return k32


@unittest.skipUnless(os.name == "nt", "so Windows")
class TestSnapshotAndTimes(unittest.TestCase):
    def test_invalid_snapshot_means_no_children(self):
        with mock.patch.object(w, "_k32", kernel32(CreateToolhelp32Snapshot=w._INVALID_HANDLE)):
            self.assertEqual(w._children_by_parent(), {})

    def test_process_times_unavailable(self):
        with mock.patch.object(w, "_k32", kernel32(GetProcessTimes=0)):
            self.assertIsNone(w._created(5))


@unittest.skipUnless(os.name == "nt", "so Windows")
class TestDescendants(unittest.TestCase):
    def test_without_root_handle(self):
        self.assertEqual(w._descendants(1, None), [])

    def test_skips_unopenable_and_reused_pids(self):
        handles = {2: 0, 3: 33, 4: 44}  # 2: sem acesso; 3: criado antes do pai (PID reaproveitado); 4: filho
        created = {10: 100, 33: 50, 44: 150}
        k32 = kernel32()
        k32.OpenProcess.side_effect = lambda access, inherit, pid: handles[pid]
        with mock.patch.object(w, "_k32", k32), \
                mock.patch.object(w, "_children_by_parent", return_value={1: [2, 3, 4]}), \
                mock.patch.object(w, "_created", side_effect=created.get):
            self.assertEqual(w._descendants(1, 10), [44])
        k32.CloseHandle.assert_called_once_with(33)


def popen(pid=7, returncode=0):
    return SimpleNamespace(pid=pid, returncode=returncode)


@unittest.skipUnless(os.name == "nt", "so Windows")
class TestTree(unittest.TestCase):
    def test_process_not_opened(self):
        k32 = kernel32(OpenProcess=0)
        with mock.patch.object(w, "_k32", k32), mock.patch.object(w, "_descendants", return_value=[]):
            tree = w.Tree(popen(returncode=3))
            tree.kill()  # fora do Job e sem handle: nada a matar aqui
            self.assertEqual(tree.reap(), (3, None))
            tree.close()
        k32.TerminateJobObject.assert_not_called()
        k32.TerminateProcess.assert_not_called()
        k32.CloseHandle.assert_called_once()  # so o Job

    def test_job_limits_refused(self):
        k32 = kernel32(SetInformationJobObject=0, K32GetProcessMemoryInfo=0)
        with mock.patch.object(w, "_k32", k32):
            tree = w.Tree(popen())
            self.assertFalse(tree._in_job)
            self.assertEqual(tree.reap(), (0, None))  # sem leitura de memoria: pico desconhecido
        k32.AssignProcessToJobObject.assert_not_called()

    def test_close_twice(self):
        k32 = kernel32()
        with mock.patch.object(w, "_k32", k32):
            tree = w.Tree(popen())
            tree.close()
            tree.close()
        self.assertEqual(k32.CloseHandle.call_count, 2)  # Job e processo, uma vez cada
