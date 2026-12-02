import io
import unittest
import zipfile
from unittest import mock

from apk_facts.tools import apkzip
from apk_facts.tools.apkzip import reader


class TestZipLimits(unittest.TestCase):
    def test_too_many_entries(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            for i in range(5):
                z.writestr(f"f{i}", b"x")
        with mock.patch.object(reader, "MAX_ENTRIES", 3), zipfile.ZipFile(buf) as z:
            with self.assertRaisesRegex(RuntimeError, "entradas"):
                apkzip.check_limits(z)

    def test_compression_ratio(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("bomb", b"\0" * (2 << 20))
        with mock.patch.object(reader, "RATIO_MIN_SIZE", 1 << 20), zipfile.ZipFile(buf) as z:
            with self.assertRaisesRegex(RuntimeError, "taxa de compressao"):
                apkzip.check_limits(z)


class TestEntries(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.apk = self.tmp.name + "/a.apk"
        with zipfile.ZipFile(self.apk, "w") as z:
            z.writestr("lib/x86/libx.so", b"\x7fELF" + b"\0" * 100)
            z.writestr("../../fora.txt", b"zip slip")  # nome hostil
            z.writestr("dir/", b"")

    def tearDown(self):
        self.tmp.cleanup()

    def test_entries_head_digest_extracted(self):
        import hashlib
        import os
        with apkzip.open_apk(self.apk) as apk:
            names = [e.name for e in apk.entries]
            self.assertEqual(names, ["lib/x86/libx.so", "../../fora.txt"])  # diretorio fica de fora
            elf, slip = apk.entries
            self.assertEqual(elf.head(4), b"\x7fELF")
            self.assertEqual(elf.digest(head=4), (hashlib.sha256(b"\x7fELF" + b"\0" * 100).hexdigest(), b"\x7fELF"))
            with slip.extracted() as path:
                self.assertEqual(os.path.basename(path), "entry.bin")  # o nome da entrada nunca vira caminho
                self.assertEqual(open(path, "rb").read(), b"zip slip")
                tmpdir = os.path.dirname(path)
            self.assertFalse(os.path.exists(path))
        self.assertFalse(os.path.exists(tmpdir))  # pasta temporaria apagada ao fechar

    def test_limits_abort_open(self):
        with mock.patch.object(reader, "MAX_ENTRIES", 1):
            with self.assertRaises(apkzip.ZipLimitError):
                with apkzip.open_apk(self.apk):
                    pass
