"""Orquestra os fatos. Cada fato vira um JSON com envelope; erro em um fato nao impede os outros
(o fato com erro sai com status=error). Com pasta de saida, run.json guarda o status global (runlog.py)."""
import os
import time
from dataclasses import dataclass

from . import preflight
from .envelope import Extraction, envelope, error_detail
from .facts import crosscheck, dex, files, manifest, native_libs, signature
from .output import clean_stale, write
from .runlog import RunLog
from .tools.apkzip import sha256_file

# ordem de execucao: no maximo uma JVM viva por vez (apksigner, apkanalyzer e dexlib2 rodam em sequencia)
SIMPLE = {"files": files, "signature": signature, "manifest": manifest, "native_libs": native_libs}
DEX = dex.NAMES
DEFAULT = ("files", "signature", "manifest", "calls", "classes", "byte_arrays", "strings", "constants",
           "native_libs")
OPTIONAL = ("crosscheck",)
ALL = DEFAULT + OPTIONAL

__all__ = ["ALL", "DEFAULT", "Context", "default_config", "run", "write"]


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


def _sha_or_none(path):
    try:
        return sha256_file(path)
    except OSError:
        return None


def run(apk_path, sections=DEFAULT, config_path=None, facts_dir=None, out_dir=None, on_done=None, out_file=None):
    """Gera os fatos pedidos. Devolve {nome: documento}. Com out_dir, grava <nome>.json e run.json.
    out_file: arquivo que o chamador vai gravar (so conferido no preflight, antes de qualquer ferramenta).

    Entradas invalidas (preflight) param antes de qualquer ferramenta: cada fato pedido sai com
    status=refused (gravado em out_dir, se der) e PreflightError e levantado com os problemas e esses documentos."""
    unknown = [s for s in sections if s not in ALL]
    if unknown:
        raise ValueError(f"fatos desconhecidos: {unknown} (validos: {', '.join(ALL)})")
    apk_path = os.path.abspath(apk_path)
    config_path = os.path.abspath(config_path or default_config())
    found = preflight.problems(apk_path, config_path, sections, out_dir, facts_dir, out_file)
    if found:
        _refuse(apk_path, config_path, sections, out_dir, preflight.PreflightError(found))
    ctx = Context(apk_path, sha256_file(apk_path), config_path, preflight.calls_dir(sections, out_dir, facts_dir),
                  list(sections))
    if out_dir:
        clean_stale(out_dir)
    log = RunLog(out_dir, apk_path, ctx.apk_sha256, _sha_or_none(config_path), sections)
    docs = {}
    for step in _steps(sections):
        for name, doc in _run_step(step, ctx, sections, out_dir):
            docs[name] = doc
            log.add(doc)
            if on_done:
                on_done(name, doc)
    log.finish()
    return docs


def _run_step(step, ctx, sections, out_dir):
    """Roda uma etapa e devolve [(fato, documento)], ja gravados em out_dir (se houver)."""
    started = time.time()
    result, err = _extract(step, ctx)
    out = []
    for name in _names_of(step, sections):
        doc = _document(name, step, result, err, ctx, started)
        out.append((name, _save(doc, out_dir, ctx, started) if out_dir else doc))
    return out


def _document(name, step, result, err, ctx, started):
    """Envelope de um fato. A etapa do DEX devolve data e issues por fato ({nome: ...})."""
    data, issues = result.data, result.issues
    if step is dex:
        data, issues = data.get(name), issues.get(name, [])
    error = f"{type(err).__name__}: {err}" if err else None
    return envelope(name, ctx.apk_path, ctx.apk_sha256, data, started, error, result.tools, _limits(name),
                    error_detail(err) if err else None, issues)


def _save(doc, out_dir, ctx, started):
    """Grava <fato>.json. Falha de gravacao (disco cheio, sem permissao) vira status=error neste fato (stage
    "write") e a execucao segue: o run.json e o codigo de saida mostram o erro em vez de um traceback."""
    name = doc["section"]
    try:
        write(doc, os.path.join(out_dir, name + ".json"))
        return doc
    except OSError as e:
        return envelope(name, ctx.apk_path, ctx.apk_sha256, None, started, f"{type(e).__name__}: {e}",
                        doc["tools"], _limits(name), error_detail(e, stage="write"))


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
    """-> (Extraction, excecao ou None). Erro em um fato vira status=error; o gate trata como ERRO."""
    try:
        return mod.extract(ctx), None
    except Exception as e:
        return Extraction({} if mod is dex else None, [], {} if mod is dex else []), e


def _refuse(apk_path, config_path, sections, out_dir, err):
    """Grava cada fato pedido com status=refused e o motivo (e o run.json), e levanta `err` (PreflightError)."""
    started = time.time()
    sha = _sha_or_none(apk_path)
    for name in sections:
        err.docs[name] = envelope(name, apk_path, sha, None, started, f"PreflightError: {err}", [],
                                  _limits(name), error_detail(err, stage="preflight"))
    if out_dir:
        _write_refusal(out_dir, apk_path, sha, config_path, sections, err)
    raise err


def _write_refusal(out_dir, apk_path, sha, config_path, sections, err):
    try:
        for name in sections:
            write(err.docs[name], os.path.join(out_dir, name + ".json"))
        RunLog(out_dir, apk_path, sha, _sha_or_none(config_path), sections).finish("refused", err.problems)
    except OSError:
        pass  # pasta de saida sem escrita ja esta entre os problemas
