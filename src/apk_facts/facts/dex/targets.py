"""Configuracao de alvos (data/targets.json): leitura, conferencia dos tipos e conversao de nomes de classe."""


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


def _str_list(v):
    return isinstance(v, list) and all(isinstance(x, str) and x for x in v)


def config_problems(cfg):
    """Confere os tipos da configuracao que os detectores leem. -> lista de problemas (vazia = ok)."""
    if not isinstance(cfg, dict):
        return ["configuracao deve ser um objeto JSON"]
    bad = []
    level = cfg.get("api_level", 30)
    if not isinstance(level, int) or isinstance(level, bool) or level < 1:
        bad.append(f"api_level deve ser inteiro >= 1 (veio {level!r})")
    calls = cfg.get("call_targets")
    if not isinstance(calls, dict):
        bad.append("call_targets e obrigatorio: {grupo: {methods: {classe: [metodos]}, class_prefixes: [...]}}")
    else:
        for g, spec in calls.items():
            if not isinstance(spec, dict):
                bad.append(f"call_targets.{g} deve ser objeto")
                continue
            meths = spec.get("methods", {})
            if not isinstance(meths, dict) or not all(_str_list(m) for m in meths.values()):
                bad.append(f"call_targets.{g}.methods deve ser {{classe: [nomes de metodo]}}")
            if not _str_list(spec.get("class_prefixes", [])):
                bad.append(f"call_targets.{g}.class_prefixes deve ser lista de textos")
    strings = cfg.get("string_targets", {})
    if not isinstance(strings, dict) or not all(_str_list(v) for v in strings.values()):
        bad.append("string_targets deve ser {grupo: [nomes de classe]}")
    consts = cfg.get("constant_targets", {})
    if not isinstance(consts, dict) or not all(
            isinstance(s, dict) and _str_list(s.get("class_prefixes", [])) for s in consts.values()):
        bad.append("constant_targets deve ser {grupo: {class_prefixes: [prefixos]}}")
    arrays = cfg.get("byte_arrays", {})
    hex_max = arrays.get("hex_max_bytes", 4096) if isinstance(arrays, dict) else None
    if not isinstance(hex_max, int) or isinstance(hex_max, bool) or hex_max < 0:
        bad.append("byte_arrays.hex_max_bytes deve ser inteiro >= 0")
    return bad
