"""Fato `crosscheck` (OPCIONAL): contraprova de `calls` com uma ferramenta independente.

`apkanalyzer dex packages` lista o que o APK referencia (tools.android.apkanalyzer). Comparamos com as
chamadas encontradas pela dexlib2 (`calls`):
- referenced_without_call: API-alvo referenciada pelo APK sem chamada direta encontrada;
- call_without_reference:  chamada encontrada sem a referencia correspondente na lista do apkanalyzer.
Divergencia e registrada, nao interpretada (ex.: referencia usada so por method handle nao e chamada)."""
import hashlib
import json
import os

from ..envelope import SCHEMA, Extraction, tool_record
from ..tools.android import apkanalyzer, locate
from .dex.targets import java_name, load_targets

NAME = "crosscheck"
LIMITS = ["comparacao por classe + nome do metodo (sem assinatura); nivel do APK inteiro (nao por DEX)",
          "prefixos-alvo: so classes referenciadas e NAO definidas no APK entram na comparacao "
          "(tipos array X[] nao entram)"]


def _check_calls_doc(calls_doc, apk_sha256):
    """calls.json precisa ser um fato calls deste schema, sem erro, do mesmo APK."""
    if calls_doc.get("schema") != SCHEMA or calls_doc.get("section") != "calls":
        raise RuntimeError(f"calls.json nao e um fato calls do schema {SCHEMA} "
                           f"(schema {calls_doc.get('schema')}, secao {calls_doc.get('section')})")
    if not calls_doc.get("ok") or calls_doc["apk"]["sha256"] != apk_sha256:
        raise RuntimeError("calls.json com erro ou de outro APK")


def load_calls(facts_dir, apk_sha256, config_sha256=None):
    """-> `data` do calls.json do MESMO APK (e, com config_sha256, da MESMA configuracao), ou RuntimeError."""
    calls_path = os.path.join(facts_dir, "calls.json") if facts_dir else None
    if not calls_path or not os.path.isfile(calls_path):
        raise RuntimeError("crosscheck precisa do calls.json (rode `apk-facts calls` antes ou use --facts-dir)")
    with open(calls_path, encoding="utf-8") as f:
        calls_doc = json.load(f)
    _check_calls_doc(calls_doc, apk_sha256)
    used = (calls_doc["data"].get("observed_targets") or {}).get("config_sha256")
    if config_sha256 and used != config_sha256:
        raise RuntimeError(f"calls.json gerado com outra configuracao (config_sha256 {used}, atual {config_sha256}): "
                           "gere o calls de novo com a mesma --config")
    return calls_doc["data"]


def extract(ctx):
    with open(ctx.config_path, "rb") as f:
        config_raw = f.read()
    calls = load_calls(ctx.facts_dir, ctx.apk_sha256, hashlib.sha256(config_raw).hexdigest())
    t_methods, t_prefixes, _ = load_targets(json.loads(config_raw))
    tool = locate.apkanalyzer()
    ref_methods, ref_classes, res = apkanalyzer.dex_packages(tool, ctx.apk_path)
    return Extraction(compare(calls, t_methods, t_prefixes, ref_methods, ref_classes), [tool_record(tool, res)])


def compare(calls, t_methods, t_prefixes, ref_methods, ref_classes):
    """Compara as chamadas da dexlib2 (`calls`, data do calls.json) com o que o apkanalyzer referencia.
    t_methods/t_prefixes: alvos de load_targets; ref_methods: {(classe, metodo)}; ref_classes: {classe}.
    Tudo em conjuntos: as diferencas saem por operacao de conjunto, sem busca em lista."""
    want_methods = {(java_name(c), m) for c, ms in t_methods.items() for m in ms}
    prefixes = tuple(p[1:].replace("/", ".") for p, _ in t_prefixes)
    referenced = ref_methods & want_methods
    referenced_prefix = {c for c in ref_classes if c.startswith(prefixes)}
    called = {(e["callee_class"], e["callee_method"]) for e in _calls_matching(calls, "class")}
    called_prefix = {e["callee_class"] for e in _calls_matching(calls, "class_prefix")} & referenced_prefix
    return {
        "referenced_targets": _as_list(referenced),
        "called_targets": _as_list(called),
        "referenced_without_call": _as_list(referenced - called),
        "call_without_reference": _as_list(called - referenced),
        "referenced_prefix_classes": len(referenced_prefix),
        "referenced_prefix_classes_without_call": sorted(referenced_prefix - called_prefix),
    }


def _calls_matching(calls, match):
    """Entradas do calls.json com pelo menos um alvo casado pelo tipo `match` (class, class_prefix...)."""
    return [e for e in calls["calls"] if any(t["match"] == match for t in e["targets"])]


def _as_list(pairs):
    return [{"class": c, "method": m} for c, m in sorted(pairs)]
