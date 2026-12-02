"""Fato `crosscheck` (OPCIONAL): contraprova de `calls` com uma ferramenta independente.

`apkanalyzer dex packages` lista o que o APK referencia (tools.android.apkanalyzer). Comparamos com as chamadas encontradas pela dexlib2 (`calls`):
- referenced_without_call: API-alvo referenciada pelo APK sem chamada direta encontrada;
- call_without_reference:  chamada encontrada sem a referencia correspondente na lista do apkanalyzer.
Divergencia e registrada, nao interpretada (ex.: referencia usada so por method handle nao e chamada)."""
import json
import os

from .dex.targets import java_name, load_targets
from ..envelope import tool_record
from ..tools.android import apkanalyzer, locate

NAME = "crosscheck"
LIMITS = ["comparacao por classe + nome do metodo (sem assinatura); nivel do APK inteiro (nao por DEX)",
          "prefixos-alvo: so classes referenciadas e NAO definidas no APK entram na comparacao (tipos array X[] nao entram)"]


def load_calls(facts_dir, apk_sha256):
    """-> `data` do calls.json do MESMO APK, ou RuntimeError."""
    calls_path = os.path.join(facts_dir, "calls.json") if facts_dir else None
    if not calls_path or not os.path.isfile(calls_path):
        raise RuntimeError("crosscheck precisa do calls.json (rode `apk-facts calls` antes ou use --facts-dir)")
    with open(calls_path, encoding="utf-8") as f:
        calls_doc = json.load(f)
    if not calls_doc.get("ok") or calls_doc["apk"]["sha256"] != apk_sha256:
        raise RuntimeError("calls.json com erro ou de outro APK")
    return calls_doc["data"]


def extract(ctx):
    calls = load_calls(ctx.facts_dir, ctx.apk_sha256)
    with open(ctx.config_path, encoding="utf-8") as f:
        t_methods, t_prefixes, _ = load_targets(json.load(f))
    tool = locate.apkanalyzer()
    ref_methods, ref_classes, res = apkanalyzer.dex_packages(tool, ctx.apk_path)
    return compare(calls, t_methods, t_prefixes, ref_methods, ref_classes), [tool_record(tool, res)]


def compare(calls, t_methods, t_prefixes, ref_methods, ref_classes):
    """Compara as chamadas da dexlib2 (`calls`, data do calls.json) com o que o apkanalyzer referencia.
    t_methods/t_prefixes: alvos de load_targets; ref_methods: {(classe, metodo)}; ref_classes: {classe}."""
    want_methods = {(java_name(c), m) for c, ms in t_methods.items() for m in ms}
    prefixes = [p[1:].replace("/", ".") for p, _ in t_prefixes]
    referenced_targets = sorted(ref_methods & want_methods)
    referenced_prefix = sorted(c for c in ref_classes if any(c.startswith(p) for p in prefixes))

    called = {(e["callee_class"], e["callee_method"]) for e in calls["calls"]
              for t in e["targets"] if t["match"] == "class"}
    called_prefix = {e["callee_class"] for e in calls["calls"]
                     for t in e["targets"] if t["match"] == "class_prefix"} & set(referenced_prefix)
    as_list = lambda s: [{"class": c, "method": m} for c, m in sorted(s)]  # noqa: E731
    return {
        "referenced_targets": as_list(referenced_targets),
        "called_targets": as_list(called),
        "referenced_without_call": as_list(set(referenced_targets) - called),
        "call_without_reference": as_list(called - set(referenced_targets)),
        "referenced_prefix_classes": len(referenced_prefix),
        "referenced_prefix_classes_without_call": sorted(set(referenced_prefix) - called_prefix),
    }
