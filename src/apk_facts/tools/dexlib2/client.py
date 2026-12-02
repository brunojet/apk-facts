"""Roda um modulo Python num processo filho com a dexlib2 no classpath e devolve o JSON que ele gravou.

O processo filho existe para a JVM (JPype) terminar junto com a etapa: no maximo uma JVM viva por vez.
Contrato com o modulo filho: recebe --apk --config --classpath --xmx --out e grava o JSON em --out.
O filho le uma COPIA da configuracao, e run() devolve os bytes dessa copia: quem chama descreve
exatamente a configuracao usada, mesmo que o arquivo mude durante a passada."""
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


def run(module, apk_path, config_path, extra_args=()):
    """-> (dict gravado pelo modulo, Tool, process.Result, jars, bytes da configuracao usada).
    extra_args: argumentos proprios do modulo, depois dos do contrato."""
    t, jars = tool(module)
    with open(config_path, "rb") as f:
        config_raw = f.read()
    with tempfile.TemporaryDirectory(prefix="apkfacts-dex-") as tmp:
        out, config_copy = os.path.join(tmp, "out.json"), os.path.join(tmp, "config.json")
        with open(config_copy, "wb") as f:
            f.write(config_raw)
        res = process.run(t, ["--apk", apk_path, "--config", config_copy,
                              "--classpath", os.pathsep.join(jars), "--xmx", locate.jvm_xmx(), "--out", out]
                          + list(extra_args))
        with open(out, encoding="utf-8") as f:
            return json.load(f), t, res, jars, config_raw
