"""Fato `calls`: chamadas diretas (invoke-*) a APIs-alvo da configuracao (`call_targets`), com quem chama.

Casamento:
  class              -> classe e metodo iguais ao alvo;
  class_prefix       -> classe chamada comeca com um prefixo-alvo;
  subclass_of_target -> classe do APK cuja cadeia de superclasses (tabela do proprio APK) chega a
                        classe-alvo, com o mesmo nome de metodo (construtores nao); a cadeia vai junto.
Indice: so as referencias de metodo da tabela da DEX que casam com algum alvo sao procuradas no loop."""
from ....tools.dexlib2.engine import Detector, js
from ..targets import java_name, load_targets

INVOKES = ("INVOKE_VIRTUAL", "INVOKE_SUPER", "INVOKE_DIRECT", "INVOKE_STATIC", "INVOKE_INTERFACE",
           "INVOKE_VIRTUAL_RANGE", "INVOKE_SUPER_RANGE", "INVOKE_DIRECT_RANGE", "INVOKE_STATIC_RANGE",
           "INVOKE_INTERFACE_RANGE", "INVOKE_POLYMORPHIC", "INVOKE_POLYMORPHIC_RANGE")


def superclass_chain(cls, supers):
    """Cadeia de superclasses consultada na tabela do proprio APK: [cls, super, super-da-super, ...].
    Para na primeira classe que nao e definida no APK (ela entra como ultimo elemento)."""
    chain, seen = [cls], {cls}
    cur = cls
    while cur in supers and supers[cur] and supers[cur] not in seen and len(chain) < 256:
        cur = supers[cur]
        chain.append(cur)
        seen.add(cur)
    return chain


def _target(h):
    t = {"group": h[0], "match": h[1], "target_class": java_name(h[2])}
    if len(h) > 3:
        t["superclass_chain"] = h[3]
    return t


class Calls(Detector):
    NAME = "calls"

    def __init__(self, cfg, jv):
        self.opcodes = frozenset(getattr(jv.Opcode, n) for n in INVOKES)
        self._method_ref = jv.ReferenceType.METHOD
        self.t_methods, self.t_prefixes, self.t_names = load_targets(cfg)
        self.supers = {}
        self.wanted = {}
        self.calls = {}
        self._in_table = {}

    def on_class(self, dex, cls, desc):
        sup = cls.getSuperclass()
        self.supers[desc] = js(sup) if sup else None

    def index(self, dex, dexfile):
        wanted = {}
        for ref in dexfile.getReferences(self._method_ref):
            hits = self._hits(js(ref.getDefiningClass()), js(ref.getName()))
            if hits:
                wanted[js(ref)] = hits
        self.wanted = wanted
        self._in_table[dex] = len(wanted)
        return bool(wanted)

    def _hits(self, cls, name):
        """Alvos que a referencia (classe, metodo) atinge: por classe, por prefixo ou, se nenhum, por subclasse."""
        hits = [(g, "class", cls) for g in self.t_methods.get(cls, {}).get(name, [])]
        hits += [(g, "class_prefix", cls) for p, g in self.t_prefixes if cls.startswith(p)]
        return hits or self._subclass_hits(cls, name)

    def _subclass_hits(self, cls, name):
        """Classe do APK (fora dos alvos) cuja cadeia de superclasses chega a uma classe-alvo com esse metodo."""
        if cls not in self.supers or cls in self.t_methods or name not in self.t_names:
            return []
        chain = superclass_chain(cls, self.supers)
        position = {c: i for i, c in enumerate(chain)}
        return [(g, "subclass_of_target", tc, [java_name(x) for x in chain[:position[tc] + 1]])
                for g, tc in self.t_names[name] if tc in position]

    def on_instruction(self, site, ins):
        callee = js(ins.getReference())
        hits = self.wanted.get(callee)
        if not hits:
            return
        key = (site.dex, site.class_desc, site.method_name, site.method_proto, callee)
        entry = self.calls.get(key)
        if entry is None:
            entry = self.calls[key] = {
                "dex": site.dex, "caller_class": java_name(site.class_desc), "caller_method": site.method_name,
                "caller_proto": site.method_proto, "callee": callee,
                "callee_class": java_name(callee.split("->", 1)[0]),
                "callee_method": callee.split("->", 1)[1].split("(", 1)[0],
                "targets": [_target(h) for h in hits],
                "count": 0}
        entry["count"] += 1

    def dex_stats(self, dex):
        return {"target_references_in_table": self._in_table.get(dex, 0)}

    def result(self):
        return {"calls": sorted(self.calls.values(),
                                key=lambda e: (e["dex"], e["caller_class"], e["caller_method"], e["callee"]))}
