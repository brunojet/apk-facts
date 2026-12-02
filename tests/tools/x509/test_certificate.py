import unittest

from cryptography.hazmat.primitives import hashes

from apk_facts.tools import x509

from .certs import ec_key, make


class TestDescribe(unittest.TestCase):
    def test_self_signed_rsa(self):
        pem, cert = make("Exemplo, Apps")
        d = x509.describe(pem)
        self.assertEqual(d["common_name"], "Exemplo, Apps")  # virgula no CN nao quebra o campo
        self.assertEqual(d["subject_fields"]["O"], ["Org, Ltda"])
        self.assertEqual(d["subject"], d["issuer"])
        self.assertTrue(d["self_signed"])
        self.assertEqual((d["serial_number"], d["version"]), ("201886b1", 3))
        self.assertEqual((d["not_before"], d["not_after"]), ("2026-03-11T19:57:39Z", "2027-03-11T19:57:39Z"))
        self.assertEqual(d["signature_algorithm"], "sha256WithRSAEncryption")
        self.assertEqual(d["public_key"], {"algorithm": "RSA", "size": 2048})
        self.assertEqual(d["sha256"], cert.fingerprint(hashes.SHA256()).hex())
        self.assertNotIn(":", d["sha1"])

    def test_issued_by_other_key(self):
        pem, _ = make("App", issuer_cn="CA", key=ec_key(), signer=ec_key())
        d = x509.describe(pem)
        self.assertEqual((d["common_name"], d["issuer_common_name"]), ("App", "CA"))
        self.assertFalse(d["self_signed"])
        self.assertEqual(d["public_key"], {"algorithm": "EC", "size": 256, "curve": "secp256r1"})
        self.assertEqual(d["signature_algorithm"], "ecdsa-with-SHA256")

    def test_same_name_but_other_signer_is_not_self_signed(self):
        pem, _ = make("App", key=ec_key(), signer=ec_key())
        self.assertFalse(x509.describe(pem)["self_signed"])

    def test_invalid_pem(self):
        with self.assertRaises(ValueError):
            x509.describe("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
