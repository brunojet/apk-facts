"""Testes de tools/process/shutdown.py (sinais de encerramento viram SystemExit)."""
import os
import signal
import unittest

from apk_facts.tools.process import shutdown

from . import orphans


class TestExitOnSignals(unittest.TestCase):
    def test_installs_existing_signals_and_returns_previous(self):
        previous = shutdown.exit_on_signals()
        try:
            self.assertIn(signal.SIGTERM, previous)
            for sig in previous:
                self.assertIs(signal.getsignal(sig), shutdown._exit)
        finally:
            for sig, handler in previous.items():
                signal.signal(sig, handler)

    def test_handler_raises_system_exit_with_signal_code(self):
        with self.assertRaises(SystemExit) as cm:
            shutdown._exit(signal.SIGTERM, None)
        self.assertEqual(cm.exception.code, 128 + signal.SIGTERM)


@unittest.skipUnless(os.name == "posix", "so Linux/macOS: no Windows o Job ja mata a arvore")
class TestNoOrphanOnSignal(unittest.TestCase):
    def test_sigterm_and_sighup_kill_the_tool(self):
        for sig in (signal.SIGTERM, signal.SIGHUP):
            survived, code = orphans.leaf_survives(lambda p, s=sig: p.send_signal(s))
            self.assertEqual((survived, code), (False, 128 + sig))
