import os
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

    def test_tool_record(self):
        tool, jars = client.tool(CHILD)
        self.assertEqual((tool.argv[1:], tool.version, jars), (["-m", CHILD], "dexlib2 3.0.9 via JPype", JARS))

    def test_run_passes_contract_and_reads_json(self):
        raw, tool, res, jars = client.run(CHILD, "a.apk", "c.json")
        self.assertEqual((raw["apk"], raw["config"], raw["xmx"]), ("a.apk", "c.json", "384m"))
        self.assertEqual(raw["classpath"].split(os.pathsep), JARS)
        self.assertEqual((res.returncode, jars), (0, JARS))

    def test_child_failure_is_tool_error(self):
        with self.assertRaises(process.ToolError) as cm:
            client.run(CHILD, "falha.apk", "c.json")
        self.assertEqual(cm.exception.detail()["stderr_tail"], "filho falhou")
