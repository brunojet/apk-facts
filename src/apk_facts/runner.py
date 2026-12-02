"""Orquestra os fatos. Cada fato vira um JSON com envelope; erro em um fato nao impede os outros
(o fato com erro sai com ok=false)."""
import json
import os
import shutil
import tempfile
import time
from dataclasses import dataclass

from . import preflight
from .envelope import envelope, error_detail
from .tools.apkzip import sha256_file
from .facts import crosscheck, dex, files, manifest, native_libs, signature

# ordem de execucao: no maximo uma JVM viva por vez (apksigner, apkanalyzer e dexlib2 rodam em sequencia)
SIMPLE = {"files": files, "signature": signature, "manifest": manifest, "native_libs": native_libs}
DEX = dex.NAMES
DEFAULT = ("files", "signature", "manifest", "calls", "classes", "byte_arrays", "strings", "constants",
           "native_libs")
OPTIONAL = ("crosscheck",)
ALL = DEFAULT + OPTIONAL


def default_config():
    return os.path.join(os.path.dirname(__file__), "data", "targets.json")


@dataclass
class Context:
    apk_path: str
    apk_sha256: str
    config_path: str
    facts_dir: object = None
    sections: object = None  # fatos pedidos (None = todos)


def _limits(name):
    if name in DEX:
        return dex.LIMITS[name]
    return (crosscheck if name == "crosscheck" else SIMPLE[name]).LIMITS


def run(apk_path, sections=DEFAULT, config_path=None, facts_dir=None, out_dir=None, on_done=None, out_file=None):
    """Gera os fatos pedidos. Devolve {nome: documento}. Com out_dir, grava <nome>.json. out_file: arquivo
    que o chamador vai gravar (so conferido no preflight, antes de qualquer ferramenta).

    Entradas invalidas (preflight) param antes de qualquer ferramenta: cada fato pedido sai com ok=false
    (gravado em out_dir, se der) e PreflightError e levantado com os problemas e esses documentos."""
    unknown = [s for s in sections if s not in ALL]
    if unknown:
        raise ValueError(f"fatos desconhecidos: {unknown} (validos: {', '.join(ALL)})")
    apk_path = os.path.abspath(apk_path)
    config_path = os.path.abspath(config_path or default_config())
    found = preflight.problems(apk_path, config_path, sections, out_dir, facts_dir, out_file)
    if found:
        _refuse(apk_path, sections, out_dir, preflight.PreflightError(found))
    ctx = Context(apk_path, sha256_file(apk_path), config_path, preflight.calls_dir(sections, out_dir, facts_dir),
                  list(sections))
    docs = {}

    def done(name, data, started, tools, exc):
        error = f"{type(exc).__name__}: {exc}" if exc else None
        doc = envelope(name, apk_path, ctx.apk_sha256, data, started, error, tools, _limits(name),
                       error_detail(exc) if exc else None)
        docs[name] = doc
        if out_dir:
            write(doc, os.path.join(out_dir, name + ".json"))
        if on_done:
            on_done(name, doc)

    for step in _steps(sections):
        started = time.time()
        datas, tools, err = _extract(step, ctx)
        for name in _names_of(step, sections):
            done(name, datas.get(name) if step is dex else datas, started, tools, err)
    return docs


def _steps(sections):
    """Modulos a rodar, na ordem de ALL; os fatos do DEX sao UMA etapa (dex) que gera todos de uma vez."""
    steps = []
    for name in ALL:
        mod = dex if name in DEX else crosscheck if name == "crosscheck" else SIMPLE[name]
        if name in sections and mod not in steps:
            steps.append(mod)
    return steps


def _names_of(step, sections):
    return [n for n in DEX if n in sections] if step is dex else [step.NAME]


def _extract(mod, ctx):
    """-> (dados, ferramentas, excecao ou None). Erro em um fato vira ok=false; o gate trata como ERRO."""
    try:
        data, tools = mod.extract(ctx)
        return data, tools, None
    except Exception as e:
        return ({} if mod is dex else None), [], e


def _refuse(apk_path, sections, out_dir, err):
    """Grava cada fato pedido com ok=false e o motivo, e levanta `err` (PreflightError)."""
    started = time.time()
    try:
        sha = sha256_file(apk_path)
    except OSError:
        sha = None
    for name in sections:
        err.docs[name] = envelope(name, apk_path, sha, None, started, f"PreflightError: {err}", [],
                                  _limits(name), error_detail(err, stage="preflight"))
        if out_dir:
            try:
                write(err.docs[name], os.path.join(out_dir, name + ".json"))
            except OSError:
                pass  # pasta de saida sem escrita ja esta entre os problemas
    raise err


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
