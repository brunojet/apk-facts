"""Leitura da configuracao de alvos (data/targets.json) e conversao de nomes de classe."""


def java_name(desc):
    """Lcom/a/B; -> com.a.B (descritores que nao sao de classe ficam como estao)."""
    return desc[1:-1].replace("/", ".") if desc.startswith("L") and desc.endswith(";") else desc


def desc_of(name):
    return "L" + name.replace(".", "/") + ";"


def load_targets(cfg):
    """-> methods: {classe_desc: {metodo: [grupos]}}, prefixes: [(prefixo_desc, grupo)],
    names: {metodo (nao-construtor): [(grupo, classe_alvo_desc)]}."""
    methods, prefixes, names = {}, [], {}
    for group, spec in cfg["call_targets"].items():
        for cls, meths in spec.get("methods", {}).items():
            d = desc_of(cls)
            for m in meths:
                methods.setdefault(d, {}).setdefault(m, []).append(group)
                if m not in ("<init>", "<clinit>"):
                    names.setdefault(m, []).append((group, d))
        for p in spec.get("class_prefixes", []):
            prefixes.append(("L" + p.replace(".", "/"), group))
    return methods, prefixes, names
