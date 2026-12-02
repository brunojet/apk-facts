import unittest

from apk_facts.facts import signature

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
