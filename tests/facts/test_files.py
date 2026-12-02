import hashlib
import os
import tempfile
import unittest

from apk_facts.facts import files
from apk_facts.runner import Context

from .. import fake_apk


class TestFiles(unittest.TestCase):
    def test_extract(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = fake_apk.make(os.path.join(tmp, "a.apk"), {"assets/x.txt": b"ola"})
            res = files.extract(Context(apk, "00", "cfg.json"))
        data, tools = res.data, res.tools
        self.assertEqual(res.issues, [])
        by_name = {e["name"]: e for e in data["entries"]}
        self.assertEqual(tools, [])
        self.assertEqual(data["count"], 4)
        self.assertEqual(by_name["assets/x.txt"]["sha256"], hashlib.sha256(b"ola").hexdigest())
        self.assertEqual(by_name["lib/arm64-v8a/libx.so"]["magic"], "7f454c46")
        self.assertEqual(data["uncompressed_total"], sum(e["size"] for e in data["entries"]))
