import time
import unittest

from apk_facts import envelope
from apk_facts.tools.process import ToolError


class TestEnvelope(unittest.TestCase):
    def test_ok_has_no_error_detail(self):
        doc = envelope.envelope("files", "a.apk", "00", {"x": 1}, time.time())
        self.assertEqual((doc["ok"], doc["error"], doc["error_detail"], doc["data"]), (True, None, None, {"x": 1}))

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
