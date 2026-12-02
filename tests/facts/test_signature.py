import unittest
from unittest import mock

from apk_facts.facts import signature
from apk_facts.runner import Context
from apk_facts.tools import process
from apk_facts.tools.android import apksigner

from .. import fake_tool
from ..tools.x509.certs import make


class TestCertificates(unittest.TestCase):
    def test_dedupe_keeps_order(self):
        a, _ = make("A")
        b, _ = make("B")
        certs = signature.certificates([a, b, a.replace("\n", "\r\n")])  # mesmo PEM com CRLF conta uma vez
        self.assertEqual([c["common_name"] for c in certs], ["A", "B"])

    def test_unreadable_pem_is_reported(self):
        certs = signature.certificates(["-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"])
        self.assertRegex(certs[0]["error"], "ilegivel")


def verify_result(parsed, pems=None, code=0, stderr=""):
    run = process.Result(code, "", stderr, 0.1, 10)
    return apksigner.Verify(parsed=parsed, exit_code=code, certificates_pem=pems, raw_output="saida", run=run)


class TestBuildData(unittest.TestCase):
    def test_without_result_is_error(self):
        with self.assertRaisesRegex(RuntimeError, "sem resultado .codigo 2.: java quebrou"):
            signature.build_data(verify_result({"verifies": None}, code=2, stderr="java quebrou\n"))

    def test_pem_not_supported(self):
        data = signature.build_data(verify_result({"verifies": False}, code=1))
        self.assertEqual((data["verifies"], data["exit_code"], data["certificates"]), (False, 1, None))

    def test_with_certificates(self):
        pem, _ = make("A")
        data = signature.build_data(verify_result({"verifies": True}, pems=[pem]))
        self.assertEqual((data["certificates"][0]["common_name"], data["raw_output"]), ("A", "saida"))


class TestExtract(unittest.TestCase):
    def run_with(self, rules):
        tool = fake_tool.make("apksigner", rules)
        with mock.patch.object(signature.locate, "apksigner", return_value=tool):
            res = signature.extract(Context("a.apk", "00", "cfg.json"))
        return res.data, res.tools

    def test_with_pem_adds_x509_record(self):
        pem, _ = make("A")
        data, tools = self.run_with([{"when": "-h", "stdout": "--print-certs-pem"}, {"stdout": "Verifies\n" + pem}])
        self.assertTrue(data["verifies"])
        self.assertEqual([t["name"] for t in tools], ["apksigner", "x509"])

    def test_without_pem_only_apksigner(self):
        data, tools = self.run_with([{"when": "-h", "stdout": ""}, {"stdout": "Verifies\n"}])
        self.assertIsNone(data["certificates"])
        self.assertEqual([t["name"] for t in tools], ["apksigner"])
