import json
import os
import tempfile
import unittest
from unittest import mock

from apk_facts.facts.dex import dexpass


class Det:
    def __init__(self, key, issues=()):
        self.key = self.NAME = key
        self._issues = list(issues)

    def result(self):
        return {self.key: [self.key]}

    def issues(self):
        return self._issues


class TestDexpass(unittest.TestCase):
    def test_collect(self):
        out = dexpass.collect([Det("calls"), Det("classes", [{"item": "x"}])], [{"dex": "classes.dex"}], 3)
        self.assertEqual(out, {"calls": ["calls"], "classes": ["classes"], "stats": [{"dex": "classes.dex"}],
                               "lossy_text": 3, "issues": {"classes": [{"item": "x"}]}})

    def test_scan_wires_jvm_detectors_and_engine(self):
        dexes = [("classes.dex", object())]
        with mock.patch.object(dexpass.jvm, "start", return_value="jv") as start, \
                mock.patch.object(dexpass.jvm, "open_dexes", return_value=dexes) as open_dexes, \
                mock.patch.object(dexpass.detectors, "build", return_value=[Det("calls")]) as build, \
                mock.patch.object(dexpass.engine, "walk", return_value=["stats"]) as walk:
            out = dexpass.scan("a.apk", {"api_level": 28}, ["a.jar"], "256m", ["calls"])
        start.assert_called_once_with(["a.jar"], "256m")
        build.assert_called_once_with({"api_level": 28}, "jv", ["calls"])
        open_dexes.assert_called_once_with("a.apk", 28)
        self.assertEqual(walk.call_args.args[0], dexes)
        self.assertEqual((out["calls"], out["stats"]), (["calls"], ["stats"]))

    def test_main_writes_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg, out = os.path.join(tmp, "c.json"), os.path.join(tmp, "o.json")
            with open(cfg, "w", encoding="utf-8") as f:
                f.write('{"api_level": 30}')
            argv = ["--apk", "a.apk", "--config", cfg, "--classpath", os.pathsep.join(["a.jar", "b.jar"]),
                    "--xmx", "1g", "--out", out, "--only", "calls,strings"]
            with mock.patch.object(dexpass, "scan", return_value={"calls": []}) as scan:
                rc = dexpass.main(argv)
            with open(out, encoding="utf-8") as f:
                data = json.load(f)
        self.assertEqual(rc, 0)
        self.assertEqual(scan.call_args.args, ("a.apk", {"api_level": 30}, ["a.jar", "b.jar"], "1g", ["calls", "strings"]))
        self.assertIn("seconds", data)
