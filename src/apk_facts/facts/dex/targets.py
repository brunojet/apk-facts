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
            _add_methods(group, desc_of(cls), meths, methods, names)
        prefixes += [("L" + p.replace(".", "/"), group) for p in spec.get("class_prefixes", [])]
    return methods, prefixes, names


def _add_methods(group, cls_desc, meths, methods, names):
    """Registra os metodos-alvo de uma classe; construtores nao entram em `names` (busca por subclasse)."""
    for m in meths:
        methods.setdefault(cls_desc, {}).setdefault(m, []).append(group)
        if m not in ("<init>", "<clinit>"):
            names.setdefault(m, []).append((group, cls_desc))


# --- conferencia dos tipos da configuracao: uma funcao por secao, cada uma devolve a lista de problemas ---

def _str_list(v):
    return isinstance(v, list) and all(isinstance(x, str) and x for x in v)


def _int_at_least(v, minimum):
    return isinstance(v, int) and not isinstance(v, bool) and v >= minimum


def _api_level(cfg):
    level = cfg.get("api_level", 30)
    return [] if _int_at_least(level, 1) else [f"api_level deve ser inteiro >= 1 (veio {level!r})"]


def _call_group(g, spec):
    if not isinstance(spec, dict):
        return [f"call_targets.{g} deve ser objeto"]
    bad = []
    meths = spec.get("methods", {})
    if not isinstance(meths, dict) or not all(_str_list(m) for m in meths.values()):
        bad.append(f"call_targets.{g}.methods deve ser {{classe: [nomes de metodo]}}")
    if not _str_list(spec.get("class_prefixes", [])):
        bad.append(f"call_targets.{g}.class_prefixes deve ser lista de textos")
    return bad


def _call_targets(cfg):
    calls = cfg.get("call_targets")
    if not isinstance(calls, dict):
        return ["call_targets e obrigatorio: {grupo: {methods: {classe: [metodos]}, class_prefixes: [...]}}"]
    return [problem for g, spec in calls.items() for problem in _call_group(g, spec)]


def _string_targets(cfg):
    strings = cfg.get("string_targets", {})
    ok = isinstance(strings, dict) and all(_str_list(v) for v in strings.values())
    return [] if ok else ["string_targets deve ser {grupo: [nomes de classe]}"]


def _constant_targets(cfg):
    consts = cfg.get("constant_targets", {})
    ok = isinstance(consts, dict) and all(
        isinstance(s, dict) and _str_list(s.get("class_prefixes", [])) for s in consts.values())
    return [] if ok else ["constant_targets deve ser {grupo: {class_prefixes: [prefixos]}}"]


def _byte_arrays(cfg):
    arrays = cfg.get("byte_arrays", {})
    hex_max = arrays.get("hex_max_bytes", 4096) if isinstance(arrays, dict) else None
    return [] if _int_at_least(hex_max, 0) else ["byte_arrays.hex_max_bytes deve ser inteiro >= 0"]


SECTION_CHECKS = (_api_level, _call_targets, _string_targets, _constant_targets, _byte_arrays)


def config_problems(cfg):
    """Confere os tipos da configuracao que os detectores leem. -> lista de problemas (vazia = ok)."""
    if not isinstance(cfg, dict):
        return ["configuracao deve ser um objeto JSON"]
    return [problem for check in SECTION_CHECKS for problem in check(cfg)]
