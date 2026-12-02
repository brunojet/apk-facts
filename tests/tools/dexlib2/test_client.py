import os
import tempfile
import unittest
from unittest import mock

from apk_facts.tools import process
from apk_facts.tools.dexlib2 import client

CHILD = "tests.tools.dexlib2.fake_child"
JARS = ["/x/smali-dexlib2-3.0.9.jar", "/x/guava.jar"]


class TestClient(unittest.TestCase):
    def setUp(self):
        for name, value in (("dexlib2_classpath", JARS), ("jvm_xmx", "384m")):
            patcher = mock.patch.object(client.locate, name, return_value=value)
            patcher.start()
            self.addCleanup(patcher.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.cfg = os.path.join(tmp.name, "c.json")
        with open(self.cfg, "wb") as f:
            f.write(b'{"call_targets": {}}')

    def test_tool_record(self):
        tool, jars = client.tool(CHILD)
        self.assertEqual((tool.argv[1:], tool.version, jars), (["-m", CHILD], "dexlib2 3.0.9 via JPype", JARS))

    def test_run_passes_contract_and_reads_json(self):
        raw, tool, res, jars, config_raw = client.run(CHILD, "a.apk", self.cfg)
        self.assertEqual((raw["apk"], raw["xmx"]), ("a.apk", "384m"))
        self.assertEqual(raw["classpath"].split(os.pathsep), JARS)
        self.assertEqual((res.returncode, jars), (0, JARS))
        # o filho le uma copia congelada; quem chama recebe os bytes dessa copia
        self.assertNotEqual(raw["config"], self.cfg)
        self.assertEqual((raw["config_bytes"], config_raw), ('{"call_targets": {}}', b'{"call_targets": {}}'))

    def test_child_failure_is_tool_error(self):
        with self.assertRaises(process.ToolError) as cm:
            client.run(CHILD, "falha.apk", self.cfg)
        self.assertEqual(cm.exception.detail()["stderr_tail"], "filho falhou")
