import time
import unittest

import apk_facts
from apk_facts import envelope
from apk_facts.tools.process import ToolError


class TestEnvelope(unittest.TestCase):
    def test_ok_has_no_error_detail(self):
        doc = envelope.envelope("files", "a.apk", "00", {"x": 1}, time.time())
        self.assertEqual((doc["ok"], doc["error"], doc["error_detail"], doc["data"]), (True, None, None, {"x": 1}))
        self.assertEqual(doc["generator"], {"name": "apk-facts", "version": apk_facts.__version__})

    def test_error_keeps_line_and_detail(self):
        err = ToolError("apksigner", "exit_code", "terminou com codigo 1: falhou", 1, "", "a\nfalhou")
        doc = envelope.envelope("signature", "a.apk", "00", {"x": 1}, time.time(), "ToolError: x", [], [],
                                envelope.error_detail(err))
        self.assertFalse(doc["ok"])
        self.assertIsNone(doc["data"])
        self.assertEqual(doc["error_detail"]["stderr_tail"], "a\nfalhou")
        self.assertEqual(doc["error_detail"]["stage"], "extract")

    def test_generic_exception(self):
        self.assertEqual(envelope.error_detail(ValueError("ruim")),
                         {"type": "ValueError", "message": "ruim", "stage": "extract"})


class TestStatus(unittest.TestCase):
    def doc(self, **kw):
        return envelope.envelope("native_libs", "a.apk", "00", {"count": 0}, time.time(), **kw)

    def test_each_status(self):
        self.assertEqual(self.doc()["status"], "complete")
        partial = self.doc(issues=[{"item": "lib/x.so", "reason": "exit_code"}])
        self.assertEqual((partial["status"], partial["ok"], len(partial["issues"])), ("partial", True, 1))
        error = self.doc(error="X: y", detail={"stage": "extract"}, issues=[{"item": "z"}])
        self.assertEqual((error["status"], error["ok"], error["issues"]), ("error", False, []))
        self.assertEqual(self.doc(error="P", detail={"stage": "preflight"})["status"], "refused")
        self.assertEqual(self.doc()["schema"], "apk-facts/4")

    def test_worst_and_exit_codes(self):
        self.assertEqual(envelope.worst(["complete", "partial", "complete"]), "partial")
        self.assertEqual(envelope.worst(["partial", "error"]), "error")
        self.assertEqual(envelope.worst([]), "complete")
        self.assertEqual([envelope.EXIT_CODES[s] for s in envelope.STATUSES], [0, 5, 4, 3])
