import unittest

from apk_facts.tools.android import apksigner

from tests import fake_tool
from tests.tools.x509.certs import make


class TestApksigner(unittest.TestCase):
    def test_signature_parse(self):
        text = """Verifies
Verified using v1 scheme (JAR signing): true
Verified using v2 scheme (APK Signature Scheme v2): false
Verified using v3.1 scheme (APK Signature Scheme v3.1): false
Verified for SourceStamp: false
Number of signers: 1
Signer #1 certificate DN: CN=Example, OU=Dev, O=Example Org
Signer #1 certificate SHA-256 digest: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
Signer #1 key size (bits): 2048
WARNING: META-INF/x not protected
"""
        d = apksigner.parse(text)
        self.assertTrue(d["verifies"])
        self.assertTrue(d["schemes"]["v1"]["verified"])
        self.assertFalse(d["schemes"]["v3.1"]["verified"])
        self.assertEqual(d["signers"][0]["certificate SHA-256 digest"][:8], "01234567")
        self.assertEqual(d["signers"][0]["certificate DN"], "CN=Example, OU=Dev, O=Example Org")
        self.assertEqual(len(d["warnings"]), 1)
        self.assertFalse(apksigner.parse("DOES NOT VERIFY\nERROR: x")["verifies"])

    def test_signature_parse_apksigner_36_plus(self):
        text = """Verifies
Verified using v3 scheme (APK Signature Scheme v3): true
Number of signers: 1
V3.0 Signer: certificate DN: CN=Exemplo, OU=Dev, C=BR
V3.0 Signer: certificate SHA-256 digest: 73c70d05
V3.0 Signer: key size (bits): 2048
"""
        d = apksigner.parse(text)
        self.assertEqual(d["signers"], [{"index": 1, "scheme": "v3.0", "certificate DN": "CN=Exemplo, OU=Dev, C=BR",
                                         "certificate SHA-256 digest": "73c70d05", "key size (bits)": "2048"}])
        self.assertEqual(d["other"], {})


class TestVerify(unittest.TestCase):
    OUT = "Verifies\nVerified using v2 scheme (APK Signature Scheme v2): true\nNumber of signers: 1\n"

    def test_with_pem(self):
        pem, _ = make("A")
        tool = fake_tool.make("apksigner", [{"when": "-h", "stdout": "  --print-certs-pem  ..."},
                                            {"when": "--print-certs-pem", "stdout": self.OUT + pem}])
        v = apksigner.verify(tool, "a.apk")
        self.assertTrue(v.parsed["verifies"])
        self.assertEqual((v.exit_code, len(v.certificates_pem)), (0, 1))

    def test_without_pem_support(self):
        tool = fake_tool.make("apksigner", [{"when": "-h", "stdout": "--print-certs"},
                                            {"stdout": "DOES NOT VERIFY\nERROR: ruim\n", "code": 1}])
        v = apksigner.verify(tool, "a.apk")
        self.assertEqual((v.parsed["verifies"], v.exit_code, v.certificates_pem), (False, 1, None))
        self.assertEqual(v.parsed["errors"], ["ERROR: ruim"])


class TestOtherLines(unittest.TestCase):
    def test_unknown_key_value_goes_to_other(self):
        d = apksigner.parse("Verifies\nAlguma coisa nova: 42\n-----BEGIN: x\n")
        self.assertEqual(d["other"], {"Alguma coisa nova": "42"})
