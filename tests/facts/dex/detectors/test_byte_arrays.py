import hashlib
import unittest
from unittest import mock

from apk_facts.facts.dex.detectors import byte_arrays
from apk_facts.facts.dex.detectors.byte_arrays import ByteArrays

from ..fakes import JList, Obj, jv, site


def _payload(data, width=1):
    return Obj(opcode="ARRAY_PAYLOAD", elementWidth=width, arrayElements=JList(data))


class TestByteArrays(unittest.TestCase):
    def test_always_asks_for_loop(self):
        self.assertTrue(ByteArrays({}, jv()).index("classes.dex", None))

    def test_url_found_with_hex_limit(self):
        raw = b"\x00xx https://10.0.0.1:1245/a \x01"
        d = ByteArrays({"byte_arrays": {"hex_max_bytes": 4}}, jv())
        d.on_instruction(site(cls="La/X;", name="init"), _payload([b - 256 if b > 127 else b for b in raw]))
        [e] = d.result()["byte_arrays"]
        self.assertEqual(e["urls"], ["https://10.0.0.1:1245/a"])
        self.assertEqual((e["class"], e["method"], e["length"]), ("a.X", "init", len(raw)))
        self.assertEqual(e["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual((e["hex"], e["hex_truncated"]), (raw[:4].hex(), True))

    def test_ignored(self):
        d = ByteArrays({}, jv())
        d.on_instruction(site(), _payload(list(b"http://a.b"), width=2))  # elemento de 2 bytes
        d.on_instruction(site(), _payload(list(b"sem url aqui")))
        with mock.patch.object(byte_arrays, "MAX_ARRAY_BYTES", 4):
            d.on_instruction(site(), _payload(list(b"http://a.b")))  # acima do limite de tamanho
        self.assertEqual((d.dex_stats("classes.dex"), d.dex_stats("classes2.dex")),
                         ({"byte_arrays_over_limit": 1}, {"byte_arrays_over_limit": 0}))
        [issue] = d.issues()
        self.assertEqual((issue["reason"], issue["length"], issue["limit"]), ("over_limit", 10, 4))
        self.assertEqual(d.result()["byte_arrays"], [])
