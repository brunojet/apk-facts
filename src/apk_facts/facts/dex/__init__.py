"""Fatos `calls`, `classes`, `byte_arrays`, `strings` e `constants`: uma passada pela dexlib2 num processo
filho. Os cinco JSON saem da mesma execucao. O motor fica em tools/dexlib2; aqui so ha regra de negocio:

  __init__.py  extract(ctx): roda o processo filho e monta os cinco fatos (este arquivo)
  dexpass.py   o processo filho: liga a JVM, monta os detectores com a configuracao e chama o motor
  detectors/   regras: um modulo por fato, cada um implementa tools.dexlib2.engine.Detector
  targets.py   configuracao de alvos: leitura, conferencia dos tipos, nomes de classe
"""
import hashlib
import json
import os

from ...envelope import tool_record
from ...tools.android import locate
from ...tools.dexlib2 import client

DEXPASS = "apk_facts.facts.dex.dexpass"  # processo filho que junta motor e detectores
NAMES = ("calls", "classes", "byte_arrays", "strings", "constants")
LIMITS = {
    "calls": ["somente chamadas DIRETAS (invoke-*) no bytecode: ausencia nao prova ausencia de uso "
              "(reflexao, codigo carregado em tempo de execucao e codigo nativo nao aparecem)"],
    "classes": ["somente classes definidas nos DEX do APK; classes do Android/Java nao estao na tabela"],
    "byte_arrays": ["somente arrays fill-array-data de 1 byte cujo conteudo, lido como texto, contem http:// "
                    "ou https://; bytes cifrados/ofuscados nao aparecem: ausencia nao prova nada",
                    "arrays com mais de 1 MB nao sao lidos (contados em dex_stats[].byte_arrays_over_limit)"],
    "strings": ["somente const-string IGUAL ao nome de uma classe-alvo (a.b.C, a/b/C ou La/b/C;); "
                "nome cifrado, montado por partes ou ofuscado nao aparece: ausencia nao prova nada"],
    "constants": ["somente campos static final com valor inicial gravado no DEX, em classes dos prefixos de "
                  "constant_targets; constante que o R8 copiou para o uso e removeu, campo atribuido em <clinit> "
                  "e classe renomeada por ofuscacao nao aparecem: ausencia nao prova nada"],
}


def extract(ctx):
    """-> {"calls": data, "classes": data, "byte_arrays": data, "strings": data, "constants": data}, tools"""
    raw, tool, res, jars, config_raw = client.run(DEXPASS, ctx.apk_path, ctx.config_path)
    rec = tool_record(tool, res)
    rec["jars"] = [os.path.basename(j) for j in jars]
    rec["jvm_xmx"] = locate.jvm_xmx()
    return assemble(raw, config_raw), [rec]


def assemble(raw, cfg_raw):
    """JSON do processo filho + bytes da configuracao -> os cinco fatos (cada um com o bloco comum)."""
    cfg = json.loads(cfg_raw)
    observed = {"config_sha256": hashlib.sha256(cfg_raw).hexdigest(), "call_targets": cfg.get("call_targets", {}),
                "string_targets": cfg.get("string_targets", {}),
                "constant_targets": cfg.get("constant_targets", {})}
    common = {"dex_stats": raw["stats"], "lossy_text_count": raw.get("lossy_text", 0), "observed_targets": observed}
    return {
        "calls": dict(common, calls=raw["calls"], count=len(raw["calls"])),
        "classes": dict(common, classes=raw["classes"], count=len(raw["classes"])),
        "byte_arrays": dict(common, arrays=raw["byte_arrays"], count=len(raw["byte_arrays"])),
        "strings": dict(common, strings=raw["strings"], count=len(raw["strings"])),
        "constants": dict(common, constants=raw["constants"], count=len(raw["constants"])),
    }
