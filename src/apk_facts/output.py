"""Gravacao dos JSON de saida (fatos e run.json)."""
import json
import os
import shutil
import tempfile


def write(doc, path):
    """Grava o JSON de forma atomica: subpasta temporaria unica na pasta de destino, arquivo com o nome final
    dentro dela e os.replace no fim (mesmo disco). Quem le nunca ve arquivo pela metade, duas execucoes no
    mesmo destino nao disputam o mesmo temporario (vale a ultima), e a subpasta sempre e apagada."""
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    work = tempfile.mkdtemp(prefix=".apkfacts-", dir=folder)
    try:
        tmp = os.path.join(work, os.path.basename(path))
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(doc, f, ensure_ascii=False, indent=1)
        os.replace(tmp, path)
    finally:
        shutil.rmtree(work, ignore_errors=True)
