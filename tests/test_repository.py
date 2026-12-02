"""Regras de formato dos arquivos do projeto (fonte, testes, configuracao e documentacao)."""
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FOLDERS = ("src", "tests", ".vscode")
TOP_FILES = (".gitattributes", ".gitignore", ".env", "LICENSE", "README.md", "pyproject.toml")
TEXT = (".py", ".json", ".toml", ".md", ".txt", ".cfg", ".ini")
SKIP = {"__pycache__", ".claude", ".git"}


def project_files():
    for name in TOP_FILES:
        path = os.path.join(ROOT, name)
        if os.path.isfile(path):
            yield path
    for folder in FOLDERS:
        for current, dirs, files in os.walk(os.path.join(ROOT, folder)):
            dirs[:] = [d for d in dirs if d not in SKIP and not d.endswith(".egg-info")]
            yield from (os.path.join(current, f) for f in files if f.endswith(TEXT))


class TestRepository(unittest.TestCase):
    def test_every_file_ends_with_newline(self):
        missing = []
        for path in project_files():
            with open(path, "rb") as f:
                data = f.read()
            if data and not data.endswith(b"\n"):
                missing.append(os.path.relpath(path, ROOT))
        self.assertEqual(missing, [], "arquivos sem quebra de linha no fim")

    def test_every_file_uses_lf(self):
        """Fim de linha Linux (LF) em todo arquivo, como no repositorio (.gitattributes: eol=lf). CRLF faz o
        diff mostrar o arquivo inteiro reescrito."""
        crlf = []
        for path in project_files():
            with open(path, "rb") as f:
                if b"\r\n" in f.read():
                    crlf.append(os.path.relpath(path, ROOT))
        self.assertEqual(crlf, [], "arquivos com CRLF (Windows): converta para LF")
