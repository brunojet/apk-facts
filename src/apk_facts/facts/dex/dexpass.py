"""Passada pelo DEX com a dexlib2 (smali, Google), chamada pelo Python via JPype.

Roda num processo Python filho (tools/dexlib2/client.py chama python -m apk_facts.facts.dex.dexpass) para
que a JVM termine junto com a etapa: no maximo uma JVM viva por vez, heap limitado (-Xmx) e
-XX:+ExitOnOutOfMemoryError (estouro de heap encerra o processo com codigo != 0 -> o pai registra erro).

Este modulo so junta as partes: liga a JVM e abre as DEX (tools/dexlib2/jvm.py), monta os detectores
(facts/dex/detectors) e entrega tudo ao motor (tools/dexlib2/engine.py). Nenhuma regra fica aqui.
"""
import argparse
import json
import os
import sys
import time

from apk_facts.facts.dex import detectors
from apk_facts.tools.dexlib2 import engine, jvm


def scan(apk_path, cfg, classpath, xmx, names=None):
    jv = jvm.start(classpath, xmx)
    dets = detectors.build(cfg, jv, names)
    stats = engine.walk(jvm.open_dexes(apk_path, cfg.get("api_level", 30)), dets)
    return collect(dets, stats, engine.lossy_text())


def collect(dets, stats, lossy_text):
    """Resultado de cada detector + numeros do motor -> o JSON que o processo pai le."""
    out = {}
    for d in dets:
        out.update(d.result())
    out["issues"] = {d.NAME: d.issues() for d in dets if d.issues()}
    out["stats"] = stats
    out["lossy_text"] = lossy_text
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m apk_facts.facts.dex.dexpass",
                                 description="Uso interno do apk-facts: passada pela dexlib2 num processo proprio.")
    ap.add_argument("--apk", required=True)
    ap.add_argument("--config", required=True)
    ap.add_argument("--classpath", required=True, help="jars separados por os.pathsep")
    ap.add_argument("--xmx", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--only", help="fatos separados por virgula (padrao: todos)")
    a = ap.parse_args(argv)
    with open(a.config, encoding="utf-8") as f:
        cfg = json.load(f)
    t0 = time.time()
    data = scan(a.apk, cfg, a.classpath.split(os.pathsep), a.xmx, a.only.split(",") if a.only else None)
    data["seconds"] = round(time.time() - t0, 2)
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
