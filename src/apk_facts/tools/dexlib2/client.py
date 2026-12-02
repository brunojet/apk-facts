"""Roda um modulo Python num processo filho com a dexlib2 no classpath e devolve o JSON que ele gravou.

O processo filho existe para a JVM (JPype) terminar junto com a etapa: no maximo uma JVM viva por vez.
Contrato com o modulo filho: recebe --apk --config --classpath --xmx --out e grava o JSON em --out."""
import json
import os
import sys
import tempfile

from .. import process
from ..android import locate
from ..android.locate import Tool


def tool(module):
    jars = locate.dexlib2_classpath()
    return Tool("dexlib2", [sys.executable, "-m", module], f"dexlib2 {locate.dexlib2_version(jars)} via JPype"), jars


def run(module, apk_path, config_path):
    """-> (dict gravado pelo modulo, Tool, process.Result, jars)"""
    t, jars = tool(module)
    with tempfile.TemporaryDirectory(prefix="apkfacts-dex-") as tmp:
        out = os.path.join(tmp, "out.json")
        res = process.run(t, ["--apk", apk_path, "--config", config_path,
                              "--classpath", os.pathsep.join(jars), "--xmx", locate.jvm_xmx(), "--out", out])
        with open(out, encoding="utf-8") as f:
            return json.load(f), t, res, jars
