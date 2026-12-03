"""Testes de facts/dex/__init__.py (extract e assemble)."""
import hashlib
import json
import os
import tempfile
import unittest
from unittest import mock

from apk_facts.facts import dex
from apk_facts.runner import Context
from apk_facts.tools import process
from apk_facts.tools.android.locate import Tool

RAW = {"calls": [1], "classes": [1, 2], "byte_arrays": [], "strings": [], "constants": [3],
       "stats": [{"dex": "classes.dex"}], "lossy_text": 2,
       "issues": {"byte_arrays": [{"item": "classes.dex a.B.c", "reason": "over_limit"}]}}


class TestAssemble(unittest.TestCase):
    def test_five_facts_share_common_block(self):
        cfg = {"call_targets": {"g": {}}, "string_targets": {"s": ["a.B"]}}
        out = dex.assemble(RAW, json.dumps(cfg).encode())
        self.assertEqual(sorted(out), sorted(dex.NAMES))
        self.assertEqual((out["classes"]["count"], out["constants"]["constants"]), (2, [3]))
        self.assertEqual((out["strings"]["lossy_text_count"], out["byte_arrays"]["count"]), (2, 0))
        observed = out["calls"]["observed_targets"]
        self.assertEqual((observed["call_targets"], observed["constant_targets"]), ({"g": {}}, {}))
        self.assertEqual(len(observed["config_sha256"]), 64)

    def test_lossy_text_default(self):
        raw = dict(RAW)
        del raw["lossy_text"]
        self.assertEqual(dex.assemble(raw, b"{}")["calls"]["lossy_text_count"], 0)


class TestExtract(unittest.TestCase):
    def test_extract(self):
        res = process.Result(0, "", "", 1.5, 200)
        tool = Tool("dexlib2", ["python"], "dexlib2 3.0.9 via JPype")
        jars = ["/x/smali-dexlib2-3.0.9.jar"]
        with tempfile.TemporaryDirectory() as tmp:
            cfg = os.path.join(tmp, "cfg.json")
            with open(cfg, "w", encoding="utf-8") as f:
                f.write("{}")
            used = b'{"api_level": 30}'
            with mock.patch.object(dex.client, "run", return_value=(RAW, tool, res, jars, used)) as run:
                res = dex.extract(Context("a.apk", "00", cfg))
        datas, tools = res.data, res.tools
        self.assertEqual(run.call_args.args, (dex.DEXPASS, "a.apk", cfg, ["--only", ",".join(dex.NAMES)]))
        self.assertEqual(datas["calls"]["count"], 1)
        self.assertEqual(res.issues, RAW["issues"])
        # config_sha256 e o da copia que o filho usou, nao o do arquivo (que pode ter mudado)
        self.assertEqual(datas["calls"]["observed_targets"]["config_sha256"], hashlib.sha256(used).hexdigest())
        self.assertEqual((tools[0]["jars"], tools[0]["peak_rss_mb"]), (["smali-dexlib2-3.0.9.jar"], 200))

    def test_requested_fact_missing_from_child_is_an_error(self):
        raw = {"calls": [], "stats": []}  # pediu calls e strings, o filho so devolveu calls
        tool = Tool("dexlib2", ["python"], "x")
        with mock.patch.object(dex.client, "run", return_value=(raw, tool, process.Result(0, "", "", 1, 1), [], b"{}")):
            with self.assertRaisesRegex(RuntimeError, "nao devolveu: strings"):
                dex.extract(Context("a.apk", "00", "cfg.json", sections=["calls", "strings"]))


class TestRequested(unittest.TestCase):
    def test_only_requested_dex_facts(self):
        self.assertEqual(dex.requested(["files", "strings", "calls"]), ["calls", "strings"])
        self.assertEqual(dex.requested(None), list(dex.NAMES))

    def test_assemble_partial(self):
        raw = {"calls": [1], "stats": [], "lossy_text": 0}
        self.assertEqual(list(dex.assemble(raw, b"{}")), ["calls"])
