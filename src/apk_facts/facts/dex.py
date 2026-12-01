"""Fatos `calls`, `classes`, `byte_arrays` e `strings`: uma passada pela dexlib2 (ver apk_facts/dexpass.py),
num processo Python filho com JPype. Os quatro JSON saem da mesma execucao."""
import hashlib
import json
import os
import sys
import tempfile

from .. import proc, toolchain
from ..common import tool_record
from ..toolchain import Tool

NAMES = ("calls", "classes", "byte_arrays", "strings")
LIMITS = {
    "calls": ["somente chamadas DIRETAS (invoke-*) no bytecode: ausencia nao prova ausencia de uso "
              "(reflexao, codigo carregado em tempo de execucao e codigo nativo nao aparecem)"],
    "classes": ["somente classes definidas nos DEX do APK; classes do Android/Java nao estao na tabela"],
    "byte_arrays": ["somente arrays fill-array-data de 1 byte cujo conteudo, lido como texto, contem http:// "
                    "ou https://; bytes cifrados/ofuscados nao aparecem: ausencia nao prova nada"],
    "strings": ["somente const-string IGUAL ao nome de uma classe-alvo (a.b.C, a/b/C ou La/b/C;); "
                "nome cifrado, montado por partes ou ofuscado nao aparece: ausencia nao prova nada"],
}


def dexlib2_tool():
    jars = toolchain.dexlib2_classpath()
    return Tool("dexlib2", [sys.executable, "-m", "apk_facts.dexpass"],
                f"dexlib2 {toolchain.dexlib2_version(jars)} via JPype"), jars


def extract(ctx):
    """-> {"calls": data, "classes": data, "byte_arrays": data, "strings": data}, tools"""
    tool, jars = dexlib2_tool()
    with tempfile.TemporaryDirectory(prefix="apkfacts-dex-") as tmp:
        out = os.path.join(tmp, "dex.json")
        res = proc.run(tool, ["--apk", ctx.apk_path, "--config", ctx.config_path,
                              "--classpath", os.pathsep.join(jars), "--xmx", toolchain.jvm_xmx(), "--out", out])
        with open(out, encoding="utf-8") as f:
            raw = json.load(f)
    rec = tool_record(tool, res)
    rec["jars"] = [os.path.basename(j) for j in jars]
    rec["jvm_xmx"] = toolchain.jvm_xmx()
    with open(ctx.config_path, "rb") as f:
        cfg_raw = f.read()
    cfg = json.loads(cfg_raw)
    observed = {"config_sha256": hashlib.sha256(cfg_raw).hexdigest(), "call_targets": cfg.get("call_targets", {}),
                "string_targets": cfg.get("string_targets", {})}
    common = {"dex_stats": raw["stats"], "lossy_text_count": raw.get("lossy_text", 0), "observed_targets": observed}
    return {
        "calls": dict(common, calls=raw["calls"], count=len(raw["calls"])),
        "classes": dict(common, classes=raw["classes"], count=len(raw["classes"])),
        "byte_arrays": dict(common, arrays=raw["byte_arrays"], count=len(raw["byte_arrays"])),
        "strings": dict(common, strings=raw["strings"], count=len(raw["strings"])),
    }, [rec]
