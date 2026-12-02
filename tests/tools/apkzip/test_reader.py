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
                self.assertRegex(os.path.basename(path), r"^entry-\w+\.bin$")  # o nome da entrada nunca vira caminho
                with open(path, "rb") as f:
                    self.assertEqual(f.read(), b"zip slip")
                tmpdir = os.path.dirname(path)
            self.assertFalse(os.path.exists(path))
        self.assertFalse(os.path.exists(tmpdir))  # pasta temporaria apagada ao fechar

    def test_limits_abort_open(self):
        with mock.patch.object(reader, "MAX_ENTRIES", 1):
            with self.assertRaises(apkzip.ZipLimitError):
                with apkzip.open_apk(self.apk):
                    pass


class TestReaderEdges(unittest.TestCase):
    def test_uncompressed_total_limit(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("a", b"x" * 10)
        with mock.patch.object(reader, "MAX_UNCOMPRESSED", 5), zipfile.ZipFile(buf) as z:
            with self.assertRaisesRegex(reader.ZipLimitError, "descompactado"):
                apkzip.check_limits(z)

    def test_digest_reads_in_chunks_and_keeps_first_head(self):
        import hashlib
        import os
        import tempfile
        data = b"\x7fELF" + b"y" * 20
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "a.apk")
            with zipfile.ZipFile(path, "w") as z:
                z.writestr("lib.so", data)
            with mock.patch.object(reader, "CHUNK", 8), apkzip.open_apk(path) as apk:
                sha, head = apk.entries[0].digest(head=4)
                self.assertEqual(apk.tmpdir(), apk.tmpdir())  # a pasta temporaria e criada uma vez so
                with apk.entries[0].extracted() as extracted:
                    os.remove(extracted)  # quem usou ja apagou: a saida nao deve falhar
        self.assertEqual((sha, head), (hashlib.sha256(data).hexdigest(), b"\x7fELF"))

    def test_two_extractions_at_once_do_not_clash(self):
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "a.apk")
            with zipfile.ZipFile(path, "w") as z:
                z.writestr("a.so", b"AAA")
                z.writestr("b.so", b"BBB")
            with apkzip.open_apk(path) as apk:
                a, b = apk.entries
                with a.extracted() as pa, b.extracted() as pb:
                    with open(pa, "rb") as fa, open(pb, "rb") as fb:
                        self.assertEqual((fa.read(), fb.read()), (b"AAA", b"BBB"))
                self.assertEqual(os.listdir(apk.tmpdir()), [])
