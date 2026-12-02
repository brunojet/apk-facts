"""Testes de tools/process/_posix.py (so Linux/macOS). O caminho feliz fica em test_execute.py."""
import os
import subprocess
import sys
import unittest

if os.name == "posix":
    from apk_facts.tools.process import _posix


@unittest.skipUnless(os.name == "posix", "so Linux/macOS")
class TestTree(unittest.TestCase):
    def test_kill_after_group_is_gone(self):
        p = subprocess.Popen([sys.executable, "-c", "pass"], **_posix.popen_kwargs())
        p.wait()  # recolhido: o grupo de processos nao existe mais
        tree = _posix.Tree(p)
        tree.kill()  # nao falha: nao ha o que matar
        tree.close()
