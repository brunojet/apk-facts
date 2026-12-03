import hashlib
import json
import os
import tempfile
import unittest
from unittest import mock

from apk_facts.envelope import SCHEMA
from apk_facts.facts import crosscheck
from apk_facts.runner import Context

from .. import fake_tool

CFG = {"call_targets": {"dcl": {"methods": {"dalvik.system.DexClassLoader": ["<init>"]}},
                        "sdk": {"class_prefixes": ["com.sdk."]}}}


def call(cls, meth, match):
    return {"callee_class": cls, "callee_method": meth, "targets": [{"match": match}]}


def write_json(path, obj):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f)


def write_calls(folder, **doc):
    """calls.json como o runner grava (schema e secao) + os campos do teste."""
    write_json(os.path.join(folder, "calls.json"), dict({"schema": SCHEMA, "section": "calls"}, **doc))


class TestLoadCalls(unittest.TestCase):
    def test_missing(self):
        with self.assertRaisesRegex(RuntimeError, "precisa do calls.json"):
            crosscheck.load_calls(None, "00")
        with tempfile.TemporaryDirectory() as tmp, self.assertRaisesRegex(RuntimeError, "precisa do calls.json"):
            crosscheck.load_calls(tmp, "00")

    def test_other_apk_or_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_calls(tmp, ok=True, apk={"sha256": "11"}, data={})
            with self.assertRaisesRegex(RuntimeError, "outro APK"):
                crosscheck.load_calls(tmp, "00")
            write_calls(tmp, ok=False, apk={"sha256": "00"}, data=None)
            with self.assertRaisesRegex(RuntimeError, "com erro"):
                crosscheck.load_calls(tmp, "00")

    def test_ok(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_calls(tmp, ok=True, apk={"sha256": "00"}, data={"calls": []})
            self.assertEqual(crosscheck.load_calls(tmp, "00"), {"calls": []})

    def test_other_schema_or_section(self):
        with tempfile.TemporaryDirectory() as tmp:
            ok = {"ok": True, "apk": {"sha256": "00"}, "data": {"calls": []}}
            for bad in ({"schema": "apk-facts/3"}, {"section": "strings"}):
                write_calls(tmp, **dict(ok, **bad))
                with self.assertRaisesRegex(RuntimeError, "nao e um fato calls"):
                    crosscheck.load_calls(tmp, "00")


class TestCompare(unittest.TestCase):
    def test_divergences(self):
        t_methods = {"Ldalvik/system/DexClassLoader;": {"<init>": ["dcl"]}, "La/B;": {"run": ["x"]}}
        calls = {"calls": [call("a.B", "run", "class"), call("com.sdk.Pay", "go", "class_prefix")]}
        out = crosscheck.compare(calls, t_methods, [("Lcom/sdk/", "sdk")],
                                 {("dalvik.system.DexClassLoader", "<init>")}, {"com.sdk.Pay", "com.sdk.Auth", "x.Y"})
        self.assertEqual(out["referenced_without_call"],
                         [{"class": "dalvik.system.DexClassLoader", "method": "<init>"}])
        self.assertEqual(out["call_without_reference"], [{"class": "a.B", "method": "run"}])
        self.assertEqual(out["referenced_prefix_classes"], 2)
        self.assertEqual(out["referenced_prefix_classes_without_call"], ["com.sdk.Auth"])


class TestExtract(unittest.TestCase):
    def test_extract(self):
        line = "M r\t1\t1\tdalvik.system.DexClassLoader void <init>(java.lang.String)\n"
        tool = fake_tool.make("apkanalyzer", [{"when": "dex packages", "stdout": line}])
        with tempfile.TemporaryDirectory() as tmp:
            cfg = os.path.join(tmp, "cfg.json")
            write_json(cfg, CFG)
            with open(cfg, "rb") as f:
                cfg_sha = hashlib.sha256(f.read()).hexdigest()
            write_calls(tmp, ok=True, apk={"sha256": "00"},
                        data={"calls": [call("dalvik.system.DexClassLoader", "<init>", "class")],
                              "observed_targets": {"config_sha256": cfg_sha}})
            with mock.patch.object(crosscheck.locate, "apkanalyzer", return_value=tool):
                res = crosscheck.extract(Context("a.apk", "00", cfg, tmp))
        data, tools = res.data, res.tools
        self.assertEqual((data["referenced_without_call"], data["call_without_reference"]), ([], []))
        self.assertEqual(tools[0]["name"], "apkanalyzer")

    def test_calls_from_other_config_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = os.path.join(tmp, "cfg.json")
            write_json(cfg, CFG)
            write_calls(tmp, ok=True, apk={"sha256": "00"},
                        data={"calls": [], "observed_targets": {"config_sha256": "outra"}})
            with self.assertRaisesRegex(RuntimeError, "outra configuracao"):
                crosscheck.extract(Context("a.apk", "00", cfg, tmp))
