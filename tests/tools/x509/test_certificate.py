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


class TestKeyTypes(unittest.TestCase):
    def test_dsa_ed25519_ed448(self):
        from cryptography.hazmat.primitives.asymmetric import dsa, ed448, ed25519
        dsa_key = dsa.generate_private_key(key_size=2048)
        pem, _ = make("A", key=dsa_key)
        self.assertEqual(x509.describe(pem)["public_key"], {"algorithm": "DSA", "size": 2048})
        for key, want in ((ed25519.Ed25519PrivateKey.generate(), {"algorithm": "Ed25519", "size": 256}),
                          (ed448.Ed448PrivateKey.generate(), {"algorithm": "Ed448", "size": 456})):
            pem, _ = make("A", key=key, hash_alg=None)
            self.assertEqual(x509.describe(pem)["public_key"], want)

    def test_unknown_key_type(self):
        from apk_facts.tools.x509 import certificate

        class Cert:
            def public_key(self):
                return object()
        self.assertEqual(certificate._public_key(Cert()), {"algorithm": "object", "size": None})


class TestUnsupportedKey(unittest.TestCase):
    def test_only_the_oid(self):
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.x509.oid import ObjectIdentifier

        from apk_facts.tools.x509 import certificate

        class Cert:
            public_key_algorithm_oid = ObjectIdentifier("1.2.643.7.1.1.1.1")  # GOST R 34.10-2012

            def public_key(self):
                raise UnsupportedAlgorithm("chave GOST")
        self.assertEqual(certificate._public_key(Cert()),
                         {"algorithm": "1.2.643.7.1.1.1.1", "size": None, "oid": "1.2.643.7.1.1.1.1"})
