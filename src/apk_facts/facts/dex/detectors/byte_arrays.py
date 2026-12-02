"""Fato `byte_arrays`: arrays de bytes (fill-array-data, 1 byte por elemento) que, lidos como texto,
contem http:// ou https://. Nao ha indice para isso: o detector pede o loop em toda DEX."""
import hashlib
import re

from ....tools.dexlib2.engine import Detector
from ..targets import java_name

URL = re.compile(rb"https?://[\x21-\x7e]+")
MAX_ARRAY_BYTES = 1 << 20


class ByteArrays(Detector):
    def __init__(self, cfg, jv):
        self.opcodes = frozenset((jv.Opcode.ARRAY_PAYLOAD,))
        self.hex_max = int(cfg.get("byte_arrays", {}).get("hex_max_bytes", 4096))
        self.arrays = []

    def index(self, dex, dexfile):
        return True

    def on_instruction(self, site, ins):
        if int(ins.getElementWidth()) != 1:
            return
        elems = ins.getArrayElements()
        if elems.size() > MAX_ARRAY_BYTES:
            return
        raw = bytes(int(x) & 0xFF for x in elems)
        urls = [u.decode("ascii") for u in URL.findall(raw)]
        if urls:
            self.arrays.append({"dex": site.dex, "class": java_name(site.class_desc), "method": site.method_name,
                                "proto": site.method_proto, "length": len(raw),
                                "sha256": hashlib.sha256(raw).hexdigest(), "urls": urls,
                                "hex": raw[:self.hex_max].hex(), "hex_truncated": len(raw) > self.hex_max})

    def result(self):
        return {"byte_arrays": self.arrays}
