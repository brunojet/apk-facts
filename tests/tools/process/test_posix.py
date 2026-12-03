"""Testes de tools/process/_posix.py (so Linux/macOS). O caminho feliz fica em test_execute.py."""
import os
import signal
import subprocess
import sys
import unittest
from unittest import mock

if os.name == "posix":
    from apk_facts.tools.process import _posix

from . import orphans


@unittest.skipUnless(os.name == "posix", "so Linux/macOS")
class TestTree(unittest.TestCase):
    def test_kill_after_group_is_gone(self):
        p = subprocess.Popen([sys.executable, "-c", "pass"], **_posix.popen_kwargs())
        p.wait()  # recolhido: o grupo de processos nao existe mais
        tree = _posix.Tree(p)
        tree.kill()  # nao falha: nao ha o que matar
        tree.close()


@unittest.skipUnless(sys.platform.startswith("linux"), "so Linux (PR_SET_PDEATHSIG)")
class TestDieWithParent(unittest.TestCase):
    def test_tool_dies_when_parent_is_killed(self):
        """SIGKILL no pai (sem chance de limpar): a ferramenta morre junto pelo PR_SET_PDEATHSIG."""
        survived, code = orphans.leaf_survives(lambda p: p.kill(), handle_signals=False)
        self.assertEqual((survived, code), (False, -signal.SIGKILL))

    def test_parent_gone_before_prctl(self):
        arm = _posix._die_with_parent()
        with mock.patch.object(_posix.os, "getppid", return_value=-1), mock.patch.object(_posix.os, "_exit") as exit_:
            arm()  # aqui o "pai" e outro: o filho sai na hora
        exit_.assert_called_once_with(1)
