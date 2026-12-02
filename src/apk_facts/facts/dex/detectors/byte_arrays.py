"""Fato `byte_arrays`: arrays de bytes (fill-array-data, 1 byte por elemento) que, lidos como texto,
contem http:// ou https://. Nao ha indice para isso: o detector pede o loop em toda DEX.
Arrays acima de MAX_ARRAY_BYTES nao sao lidos; quantos foram pulados sai em dex_stats."""
import hashlib
import re

from ....tools.dexlib2.engine import Detector, array_bytes
from ..targets import java_name

URL = re.compile(rb"https?://[\x21-\x7e]+")
MAX_ARRAY_BYTES = 1 << 20


class ByteArrays(Detector):
    NAME = "byte_arrays"

    def __init__(self, cfg, jv):
        self.opcodes = frozenset((jv.Opcode.ARRAY_PAYLOAD,))
        self.hex_max = int(cfg.get("byte_arrays", {}).get("hex_max_bytes", 4096))
        self.arrays = []
        self._over_limit = {}
        self._issues = []

    def index(self, dex, dexfile):
        return True

    def on_instruction(self, site, ins):
        if int(ins.getElementWidth()) != 1:
            return
        raw = array_bytes(ins, MAX_ARRAY_BYTES)
        if raw is None:
            self._over_limit[site.dex] = self._over_limit.get(site.dex, 0) + 1
            self._issues.append({"item": f"{site.dex} {java_name(site.class_desc)}.{site.method_name}",
                                 "reason": "over_limit", "length": int(ins.getArrayElements().size()),
                                 "limit": MAX_ARRAY_BYTES})
            return
        urls = [u.decode("ascii") for u in URL.findall(raw)]
        if urls:
            self.arrays.append({"dex": site.dex, "class": java_name(site.class_desc), "method": site.method_name,
                                "proto": site.method_proto, "length": len(raw),
                                "sha256": hashlib.sha256(raw).hexdigest(), "urls": urls,
                                "hex": raw[:self.hex_max].hex(), "hex_truncated": len(raw) > self.hex_max})

    def dex_stats(self, dex):
        return {"byte_arrays_over_limit": self._over_limit.get(dex, 0)}

    def issues(self):
        return self._issues

    def result(self):
        return {"byte_arrays": self.arrays}
