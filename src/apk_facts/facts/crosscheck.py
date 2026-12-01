"""Fato `crosscheck` (OPCIONAL): contraprova de `calls` com uma ferramenta independente.

`apkanalyzer dex packages` lista o que cada APK referencia (linhas "M r ..." = metodo referenciado e nao
definido no APK; "C r ..." = classe). Comparamos com as chamadas encontradas pela dexlib2 (`calls`):
- referenced_without_call: API-alvo referenciada pelo APK sem chamada direta encontrada;
- call_without_reference:  chamada encontrada sem a referencia correspondente na lista do apkanalyzer.
Divergencia e registrada, nao interpretada (ex.: referencia usada so por method handle nao e chamada)."""
import json
import os

from .. import proc, toolchain
from ..common import tool_record
from ..targets import load_targets, java_name

NAME = "crosscheck"
LIMITS = ["comparacao por classe + nome do metodo (sem assinatura); nivel do APK inteiro (nao por DEX)",
          "prefixos-alvo: so classes referenciadas e NAO definidas no APK entram na comparacao (tipos array X[] nao entram)"]


def referenced(text):
    """-> (metodos referenciados {(classe, metodo)}, classes referenciadas {classe})."""
    methods, classes = set(), set()
    for line in text.splitlines():
        cols = line.split("\t")
        if len(cols) < 4:
            continue
        kind = cols[0].split()
        if len(kind) < 2 or kind[1] != "r":
            continue
        name = cols[-1]
        if kind[0] == "C":
            if not name.endswith("[]"):  # tipo array: nao e alvo de chamada
                classes.add(name)
        elif kind[0] == "M" and "(" in name:
            cls = name.split(" ", 1)[0]
            meth = name.split("(", 1)[0].rsplit(" ", 1)[-1]
            methods.add((cls, meth))
    return methods, classes


def extract(ctx):
    calls_path = os.path.join(ctx.facts_dir, "calls.json") if ctx.facts_dir else None
    if not calls_path or not os.path.isfile(calls_path):
        raise RuntimeError("crosscheck precisa do calls.json (rode `apk-facts calls` antes ou use --facts-dir)")
    with open(calls_path, encoding="utf-8") as f:
        calls_doc = json.load(f)
    if not calls_doc.get("ok") or calls_doc["apk"]["sha256"] != ctx.apk_sha256:
        raise RuntimeError("calls.json com erro ou de outro APK")
    with open(ctx.config_path, encoding="utf-8") as f:
        t_methods, t_prefixes, _ = load_targets(json.load(f))

    tool = toolchain.apkanalyzer()
    res = proc.run(tool, ["dex", "packages", ctx.apk_path])
    ref_methods, ref_classes = referenced(res.stdout)

    want_methods = {(java_name(c), m) for c, ms in t_methods.items() for m in ms}
    prefixes = [p[1:].replace("/", ".") for p, _ in t_prefixes]
    referenced_targets = sorted(ref_methods & want_methods)
    referenced_prefix = sorted(c for c in ref_classes if any(c.startswith(p) for p in prefixes))

    called = {(e["callee_class"], e["callee_method"]) for e in calls_doc["data"]["calls"]
              for t in e["targets"] if t["match"] == "class"}
    called_prefix = {e["callee_class"] for e in calls_doc["data"]["calls"]
                     for t in e["targets"] if t["match"] == "class_prefix"} & set(referenced_prefix)
    as_list = lambda s: [{"class": c, "method": m} for c, m in sorted(s)]  # noqa: E731
    return {
        "referenced_targets": as_list(referenced_targets),
        "called_targets": as_list(called),
        "referenced_without_call": as_list(set(referenced_targets) - called),
        "call_without_reference": as_list(called - set(referenced_targets)),
        "referenced_prefix_classes": len(referenced_prefix),
        "referenced_prefix_classes_without_call": sorted(set(referenced_prefix) - called_prefix),
    }, [tool_record(tool, res)]
