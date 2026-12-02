"""Fato `strings`: strings constantes (const-string) IGUAIS a um nome de classe-alvo (`string_targets`),
nas tres grafias a.b.C, a/b/C e La/b/C;. Indice: so entra no loop a DEX cuja tabela de strings tem alguma."""
from ....tools.dexlib2.engine import Detector, js
from ..targets import java_name


def string_forms(cfg):
    """{texto: [(grupo, classe), ...]} com as 3 grafias exatas de cada classe-alvo: a.b.C, a/b/C, La/b/C;
    A mesma classe em varios grupos fica com todos eles, na ordem da configuracao."""
    out = {}
    for group, names in cfg.get("string_targets", {}).items():
        for name in names:
            _add_spellings(out, group, name)
    return out


def _add_spellings(out, group, name):
    for text in _spellings(name):
        targets = out.setdefault(text, [])
        if (group, name) not in targets:
            targets.append((group, name))


def _spellings(name):
    slash = name.replace(".", "/")
    return name, slash, "L" + slash + ";"


class Strings(Detector):
    NAME = "strings"

    def __init__(self, cfg, jv):
        self.opcodes = frozenset((jv.Opcode.CONST_STRING, jv.Opcode.CONST_STRING_JUMBO))
        self.t_strings = string_forms(cfg)
        self.wanted = {}
        self.strings = {}
        self._in_table = {}

    def index(self, dex, dexfile):
        wanted = {}
        for sref in dexfile.getStringReferences():
            v = js(sref.getString())
            if v in self.t_strings:
                wanted[v] = self.t_strings[v]
        self.wanted = wanted
        self._in_table[dex] = len(wanted)
        return bool(wanted)

    def on_instruction(self, site, ins):
        v = js(ins.getReference().getString())
        if v not in self.wanted:
            return
        key = (site.dex, site.class_desc, site.method_name, site.method_proto, v)
        e = self.strings.get(key)
        if e is None:
            targets = self.wanted[v]
            group, cls_name = targets[0]
            e = self.strings[key] = {"dex": site.dex, "class": java_name(site.class_desc),
                                     "method": site.method_name, "proto": site.method_proto, "value": v,
                                     "target_class": cls_name, "group": group,
                                     "groups": list(dict.fromkeys(g for g, _ in targets)), "count": 0}
        e["count"] += 1

    def dex_stats(self, dex):
        return {"target_strings_in_table": self._in_table.get(dex, 0)}

    def result(self):
        return {"strings": sorted(self.strings.values(),
                                  key=lambda e: (e["dex"], e["class"], e["method"], e["value"]))}
