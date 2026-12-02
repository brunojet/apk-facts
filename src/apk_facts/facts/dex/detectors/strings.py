"""Fato `strings`: strings constantes (const-string) IGUAIS a um nome de classe-alvo (`string_targets`),
nas tres grafias a.b.C, a/b/C e La/b/C;. Indice: so entra no loop a DEX cuja tabela de strings tem alguma."""
from ....tools.dexlib2.engine import js
from ....tools.dexlib2.indexed import SiteCounter, TableIndexed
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


def _found(site, value, targets):
    group, cls_name = targets[0]
    return {"dex": site.dex, "class": java_name(site.class_desc), "method": site.method_name,
            "proto": site.method_proto, "value": value, "target_class": cls_name, "group": group,
            "groups": list(dict.fromkeys(g for g, _ in targets))}


class Strings(TableIndexed):
    NAME = "strings"
    STAT_KEY = "target_strings_in_table"

    def __init__(self, cfg, jv):
        super().__init__()
        self.opcodes = frozenset((jv.Opcode.CONST_STRING, jv.Opcode.CONST_STRING_JUMBO))
        self.t_strings = string_forms(cfg)
        self.strings = SiteCounter()

    def find_in_table(self, dexfile):
        """Strings da tabela da DEX iguais a uma grafia de classe-alvo -> {texto: [(grupo, classe)]}."""
        found = (js(sref.getString()) for sref in dexfile.getStringReferences())
        return {v: self.t_strings[v] for v in found if v in self.t_strings}

    def on_instruction(self, site, ins):
        v = js(ins.getReference().getString())
        targets = self.wanted.get(v)
        if targets:
            self.strings.add(site, v, lambda: _found(site, v, targets))

    def result(self):
        return {"strings": self.strings.entries(lambda e: (e["dex"], e["class"], e["method"], e["value"]))}
