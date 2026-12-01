"""Passada pelo DEX com a dexlib2 (smali, Google), chamada pelo Python via JPype.

Roda num processo Python filho (python -m apk_facts.dexpass) para que a JVM termine junto com a etapa:
no maximo uma JVM viva por vez, heap limitado (-Xmx) e -XX:+ExitOnOutOfMemoryError (estouro de heap
encerra o processo com codigo != 0 -> o pai registra erro).

Emite, num JSON intermediario, quatro fatos:
- calls:       chamadas diretas (invoke-*) a APIs-alvo da configuracao, com quem chama. Casamento:
                 class            -> classe e metodo iguais ao alvo;
                 class_prefix     -> classe chamada comeca com um prefixo-alvo;
                 subclass_of_target -> classe do APK cuja cadeia de superclasses (tabela do proprio APK)
                                     chega a classe-alvo, com o mesmo nome de metodo; a cadeia vai junto;
- classes:     tabela de classes definidas no APK: superclasse, interfaces, flags;
- byte_arrays: arrays de bytes (fill-array-data, 1 byte por elemento) que lidos como texto contem
               http:// ou https://;
- strings:     strings constantes (const-string) IGUAIS a um nome de classe-alvo (a.b.C, a/b/C ou La/b/C;).
Nenhuma regra de negocio: so leitura pela API da dexlib2.
"""
import argparse
import hashlib
import os
import json
import re
import sys
import time

from apk_facts.targets import java_name, load_targets

URL = re.compile(rb"https?://[\x21-\x7e]+")
MAX_ARRAY_BYTES = 1 << 20


def js(obj):
    """Texto Java -> texto Python. Strings do DEX podem ter surrogates soltos (comum em ofuscacao), que nao
    existem em UTF-8 valido: nesse caso o Java codifica o caractere invalido como '?' (registrado em
    'lossy_text')."""
    try:
        return str(obj)
    except UnicodeDecodeError:
        _LOSSY[0] += 1
        return bytes(obj.toString().getBytes("UTF-8")).decode("utf-8", "replace")


_LOSSY = [0]


def scan(apk_path, cfg, classpath, xmx):
    import jpype
    import jpype.imports  # noqa: F401
    jpype.startJVM(f"-Xmx{xmx}", "-XX:+ExitOnOutOfMemoryError", classpath=classpath, convertStrings=False)
    from com.android.tools.smali.dexlib2 import DexFileFactory, Opcode, Opcodes, ReferenceType
    from java.io import File

    invokes = {getattr(Opcode, n) for n in (
        "INVOKE_VIRTUAL", "INVOKE_SUPER", "INVOKE_DIRECT", "INVOKE_STATIC", "INVOKE_INTERFACE",
        "INVOKE_VIRTUAL_RANGE", "INVOKE_SUPER_RANGE", "INVOKE_DIRECT_RANGE", "INVOKE_STATIC_RANGE",
        "INVOKE_INTERFACE_RANGE", "INVOKE_POLYMORPHIC", "INVOKE_POLYMORPHIC_RANGE")}
    array_payload = Opcode.ARRAY_PAYLOAD
    const_strings = {Opcode.CONST_STRING, Opcode.CONST_STRING_JUMBO}

    t_methods, t_prefixes, t_names = load_targets(cfg)
    t_strings = string_forms(cfg)
    container = DexFileFactory.loadDexContainer(File(apk_path), Opcodes.forApi(int(cfg.get("api_level", 30))))
    dex_names = sorted(js(n) for n in container.getDexEntryNames())
    dexes = [(n, container.getEntry(n).getDexFile()) for n in dex_names]

    # 1) classes definidas no APK (todas as DEX)
    classes, supers = [], {}
    for n, d in dexes:
        for c in d.getClasses():
            t = js(c.getType())
            sup = c.getSuperclass()
            supers[t] = js(sup) if sup else None
            classes.append({"dex": n, "class": java_name(t), "superclass": java_name(js(sup)) if sup else None,
                            "interfaces": [java_name(js(i)) for i in c.getInterfaces()],
                            "access_flags": int(c.getAccessFlags())})

    hex_max = int(cfg.get("byte_arrays", {}).get("hex_max_bytes", 4096))
    calls, arrays, strings, stats = {}, [], {}, []
    for n, d in dexes:
        # 2) referencias da tabela do DEX que casam com algum alvo
        wanted = {}
        for ref in d.getReferences(ReferenceType.METHOD):
            cls, name = js(ref.getDefiningClass()), js(ref.getName())
            hits = [(g, "class", cls) for g in t_methods.get(cls, {}).get(name, [])]
            hits += [(g, "class_prefix", cls) for p, g in t_prefixes if cls.startswith(p)]
            if not hits and cls in supers and cls not in t_methods and name in t_names:
                chain = superclass_chain(cls, supers)
                for g, tc in t_names[name]:
                    if tc in chain:
                        hits.append((g, "subclass_of_target", tc, [java_name(x) for x in chain[:chain.index(tc) + 1]]))
            if hits:
                wanted[js(ref)] = hits
        # 3) strings da tabela do DEX iguais a um nome de classe-alvo
        wanted_str = {}
        for sref in d.getStringReferences():
            v = js(sref.getString())
            if v in t_strings:
                wanted_str[v] = t_strings[v]
        n_methods = n_ins = 0
        for c in d.getClasses():
            ct = js(c.getType())
            for m in c.getMethods():
                impl = m.getImplementation()
                if impl is None:
                    continue
                n_methods += 1
                site_key = None
                for ins in impl.getInstructions():
                    n_ins += 1
                    op = ins.getOpcode()
                    if op in invokes:
                        if not wanted:
                            continue
                        callee = js(ins.getReference())
                        hits = wanted.get(callee)
                        if not hits:
                            continue
                        if site_key is None:
                            site_key = (n, ct, js(m.getName()), _proto(m))
                        entry = calls.get((site_key, callee))
                        if entry is None:
                            entry = calls[(site_key, callee)] = {
                                "dex": n, "caller_class": java_name(ct), "caller_method": js(m.getName()),
                                "caller_proto": site_key[3], "callee": callee,
                                "callee_class": java_name(callee.split("->", 1)[0]),
                                "callee_method": callee.split("->", 1)[1].split("(", 1)[0],
                                "targets": [_target(h) for h in hits],
                                "count": 0}
                        entry["count"] += 1
                    elif op in const_strings:
                        if not wanted_str:
                            continue
                        v = js(ins.getReference().getString())
                        if v not in wanted_str:
                            continue
                        key = (n, ct, js(m.getName()), _proto(m), v)
                        e = strings.get(key)
                        if e is None:
                            group, cls_name = wanted_str[v]
                            e = strings[key] = {"dex": n, "class": java_name(ct), "method": key[2], "proto": key[3],
                                                "value": v, "target_class": cls_name, "group": group, "count": 0}
                        e["count"] += 1
                    elif op == array_payload and int(ins.getElementWidth()) == 1:
                        elems = ins.getArrayElements()
                        if elems.size() > MAX_ARRAY_BYTES:
                            continue
                        raw = bytes(int(x) & 0xFF for x in elems)
                        urls = [u.decode("ascii") for u in URL.findall(raw)]
                        if urls:
                            arrays.append({"dex": n, "class": java_name(ct), "method": js(m.getName()),
                                           "proto": _proto(m), "length": len(raw),
                                           "sha256": hashlib.sha256(raw).hexdigest(), "urls": urls,
                                           "hex": raw[:hex_max].hex(), "hex_truncated": len(raw) > hex_max})
        stats.append({"dex": n, "methods_with_code": n_methods, "instructions": n_ins,
                      "target_references_in_table": len(wanted), "target_strings_in_table": len(wanted_str)})
    return {"classes": classes, "calls": sorted(calls.values(), key=lambda e: (e["dex"], e["caller_class"],
                                                                             e["caller_method"], e["callee"])),
            "byte_arrays": arrays,
            "strings": sorted(strings.values(), key=lambda e: (e["dex"], e["class"], e["method"], e["value"])),
            "stats": stats, "lossy_text": _LOSSY[0]}


def string_forms(cfg):
    """{texto: (grupo, classe)} com as 3 grafias exatas de cada classe-alvo: a.b.C, a/b/C, La/b/C;"""
    out = {}
    for group, names in cfg.get("string_targets", {}).items():
        for name in names:
            slash = name.replace(".", "/")
            for form in (name, slash, "L" + slash + ";"):
                out[form] = (group, name)
    return out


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


def _proto(m):
    return "(" + "".join(js(p) for p in m.getParameterTypes()) + ")" + js(m.getReturnType())


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m apk_facts.dexpass",
                                 description="Uso interno do apk-facts: passada pela dexlib2 num processo proprio.")
    ap.add_argument("--apk", required=True)
    ap.add_argument("--config", required=True)
    ap.add_argument("--classpath", required=True, help="jars separados por os.pathsep")
    ap.add_argument("--xmx", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    with open(a.config, encoding="utf-8") as f:
        cfg = json.load(f)
    t0 = time.time()
    data = scan(a.apk, cfg, a.classpath.split(os.pathsep), a.xmx)
    data["seconds"] = round(time.time() - t0, 2)
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
