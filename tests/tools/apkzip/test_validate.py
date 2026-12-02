import os
import tempfile
import unittest
import zipfile
from unittest import mock

from apk_facts.tools.apkzip import reader, validate


class TestApkProblems(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def path(self, name):
        return os.path.join(self.tmp.name, name)

    def zip_with(self, *names):
        p = self.path("a.apk")
        with zipfile.ZipFile(p, "w") as z:
            for n in names:
                z.writestr(n, b"x")
        return p

    def test_valid(self):
        self.assertEqual(validate.apk_problems(self.zip_with("AndroidManifest.xml", "classes.dex")), [])

    def test_missing(self):
        self.assertRegex(validate.apk_problems(self.path("nada.apk"))[0], "nao encontrado")

    def test_directory(self):
        self.assertRegex(validate.apk_problems(self.tmp.name)[0], "nao e um arquivo")

    def test_empty(self):
        open(self.path("v.apk"), "wb").close()
        self.assertRegex(validate.apk_problems(self.path("v.apk"))[0], "vazio")

    def test_not_zip(self):
        with open(self.path("t.apk"), "wb") as f:
            f.write(b"nao sou zip")
        self.assertRegex(validate.apk_problems(self.path("t.apk"))[0], "zip valido")

    def test_without_manifest(self):
        self.assertRegex(validate.apk_problems(self.zip_with("classes.dex"))[0], "AndroidManifest.xml")

    def test_zip_limits(self):
        p = self.zip_with("AndroidManifest.xml", "a", "b", "c")
        with mock.patch.object(reader, "MAX_ENTRIES", 2):
            self.assertRegex(validate.apk_problems(p)[0], "limites")


class TestUnreadable(unittest.TestCase):
    def test_os_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "a.apk")
            with open(path, "wb") as f:
                f.write(b"PK")
            with mock.patch.object(validate.zipfile, "ZipFile", side_effect=PermissionError("sem acesso")):
                self.assertRegex(validate.apk_problems(path)[0], "ilegivel: sem acesso")
