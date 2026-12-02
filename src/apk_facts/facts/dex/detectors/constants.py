"""Fato `constants`: campos `static final` com valor constante gravado no DEX (valor inicial do campo),
nas classes cujo nome comeca com um prefixo de `constant_targets`. Ex.: BuildConfig.VERSION_NAME de um SDK.

So le a tabela de classes: nao pede o loop de instrucoes. Registra o que esta no DEX, sem interpretar
(qual campo e "a versao" e decisao do consumidor)."""
import math

from ....tools.dexlib2.engine import Detector, js
from ..targets import java_name

# tipos de valor do formato DEX (encoded_value): so primitivos e String sao registrados
_INTS = {0x00, 0x02, 0x04, 0x06}          # byte, short, int, long
_FLOATS = {0x10, 0x11}                    # float, double
_CHAR, _STRING, _BOOLEAN = 0x03, 0x17, 0x1F
_STATIC_FINAL = 0x0008 | 0x0010


def prefixes(cfg):
    """[(prefixo em descritor, grupo)] de constant_targets: {grupo: {"class_prefixes": [...]}}"""
    return [("L" + p.replace(".", "/"), g)
            for g, spec in cfg.get("constant_targets", {}).items() for p in spec.get("class_prefixes", [])]


def value_of(iv):
    """EncodedValue -> valor JSON, ou None se nao for primitivo/String."""
    t = int(iv.getValueType())
    if t == _STRING:
        return js(iv.getValue())
    if t in _INTS:
        return int(iv.getValue())
    if t == _BOOLEAN:
        return bool(iv.getValue())
    if t == _CHAR:
        return str(iv.getValue())
    if t in _FLOATS:
        v = float(iv.getValue())
        return v if math.isfinite(v) else repr(v)
    return None


class Constants(Detector):
    NAME = "constants"

    def __init__(self, cfg, jv):
        self.prefixes = prefixes(cfg)
        self.constants = []

    def on_class(self, dex, cls, desc):
        groups = sorted({g for p, g in self.prefixes if desc.startswith(p)})
        if not groups:
            return
        for f in cls.getStaticFields():
            if int(f.getAccessFlags()) & _STATIC_FINAL != _STATIC_FINAL:
                continue
            iv = f.getInitialValue()
            value = value_of(iv) if iv is not None else None
            if value is None:
                continue
            self.constants.append({"dex": dex, "class": java_name(desc), "field": js(f.getName()),
                                   "type": java_name(js(f.getType())), "value": value, "groups": groups})

    def result(self):
        return {"constants": sorted(self.constants, key=lambda e: (e["dex"], e["class"], e["field"]))}
