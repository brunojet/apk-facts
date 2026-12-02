"""Orquestra os fatos. Cada fato vira um JSON com envelope; erro em um fato nao impede os outros
(o fato com erro sai com ok=false)."""
import json
import os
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


def _limits(name):
    if name in DEX:
        return dex.LIMITS[name]
    return (crosscheck if name == "crosscheck" else SIMPLE[name]).LIMITS


def run(apk_path, sections=DEFAULT, config_path=None, facts_dir=None, out_dir=None, on_done=None):
    """Gera os fatos pedidos. Devolve {nome: documento}. Com out_dir, grava <nome>.json.

    Entradas invalidas (preflight) param antes de qualquer ferramenta: cada fato pedido sai com ok=false
    (gravado em out_dir, se der) e PreflightError e levantado com os problemas e esses documentos."""
    unknown = [s for s in sections if s not in ALL]
    if unknown:
        raise ValueError(f"fatos desconhecidos: {unknown} (validos: {', '.join(ALL)})")
    apk_path = os.path.abspath(apk_path)
    config_path = os.path.abspath(config_path or default_config())
    found = preflight.problems(apk_path, config_path, sections, out_dir, facts_dir)
    if found:
        _refuse(apk_path, sections, out_dir, preflight.PreflightError(found))
    ctx = Context(apk_path, sha256_file(apk_path), config_path, facts_dir or out_dir)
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

    dex_done = False
    for name in ALL:
        if name not in sections:
            continue
        if name in DEX:
            if dex_done:
                continue
            dex_done = True
            started = time.time()
            try:
                datas, tools = dex.extract(ctx)
                err = None
            except Exception as e:  # o fato registra o erro; o gate trata como ERRO
                datas, tools, err = {}, [], e
            for n in DEX:
                if n in sections:
                    done(n, datas.get(n), started, tools, err)
            continue
        mod = crosscheck if name == "crosscheck" else SIMPLE[name]
        started = time.time()
        try:
            data, tools = mod.extract(ctx)
            err = None
        except Exception as e:
            data, tools, err = None, [], e
        done(name, data, started, tools, err)
    return docs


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
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, indent=1)
    os.replace(tmp, path)
