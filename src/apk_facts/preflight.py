"""Conferencia das entradas ANTES de qualquer ferramenta (fast-exit).

APK inexistente, que nao e zip ou sem manifest, configuracao invalida ou pasta de saida sem permissao
de escrita param tudo aqui, com mensagem clara, em vez de virar dez erros de ferramenta pela metade."""
import json
import os
import tempfile

from .facts.dex.targets import config_problems
from .tools import process
from .tools.android import locate
from .tools.apkzip import apk_problems


class PreflightError(Exception):
    """Entradas invalidas. `problems`: lista de mensagens; `docs`: os fatos pedidos, todos com ok=false."""

    def __init__(self, problems, docs=None):
        super().__init__("; ".join(problems))
        self.problems, self.docs = problems, docs or {}

    def detail(self):
        return {"type": "PreflightError", "message": str(self), "problems": self.problems}


def _config(path):
    try:
        with open(path, encoding="utf-8") as f:
            cfg = json.load(f)
    except FileNotFoundError:
        return [f"configuracao nao encontrada: {path}"]
    except (OSError, UnicodeDecodeError) as e:
        return [f"configuracao ilegivel: {e}"]
    except json.JSONDecodeError as e:
        return [f"configuracao nao e JSON valido ({path}): {e}"]
    return [f"configuracao {os.path.basename(path)}: {p}" for p in config_problems(cfg)]


def _writable_dir(path, what):
    if os.path.exists(path) and not os.path.isdir(path):
        return [f"{what} existe e nao e pasta: {path}"]
    try:
        os.makedirs(path, exist_ok=True)
        with tempfile.TemporaryFile(dir=path):
            pass
    except OSError as e:
        return [f"{what} sem permissao de escrita: {path} ({e.strerror or e})"]
    return []


NO_TOOLS = {"files"}                     # so zipfile: nenhuma ferramenta externa
NO_JVM = NO_TOOLS | {"native_libs"}       # llvm: ferramenta externa sem JVM


def _settings(sections):
    """Variaveis de ambiente da execucao que os fatos pedidos usam (heap da JVM, timeout, limite de saida)."""
    reads = []
    if any(s not in NO_JVM for s in sections):
        reads.append(locate.jvm_xmx)
    if any(s not in NO_TOOLS for s in sections):
        reads += [process.default_timeout, process.default_max_output]
    found = []
    for read in reads:
        try:
            read()
        except ValueError as e:
            found.append(str(e))
    return found


def _out_file(path):
    if os.path.isdir(path):
        return [f"arquivo de saida e uma pasta: {path}"]
    return _writable_dir(os.path.dirname(os.path.abspath(path)), "pasta do arquivo de saida")


def calls_dir(sections, out_dir=None, facts_dir=None):
    """Pasta de onde o crosscheck le o calls.json: a de saida quando calls roda junto (o recem-gerado),
    senao facts_dir (ou out_dir)."""
    return out_dir if "calls" in sections else (facts_dir or out_dir)


def _crosscheck(sections, out_dir, facts_dir):
    if "crosscheck" not in sections:
        return []
    if "calls" in sections:
        return [] if out_dir else ["crosscheck junto com calls precisa de pasta de saida (out_dir) para o calls.json"]
    folder = calls_dir(sections, out_dir, facts_dir)
    calls = os.path.join(folder or "", "calls.json")
    if folder and os.path.isfile(calls):
        return []
    return [f"crosscheck precisa do calls.json do mesmo APK (nao achei {calls})"]


def problems(apk_path, config_path, sections, out_dir=None, facts_dir=None, out_file=None):
    """-> lista de problemas (vazia = pode rodar). out_file: arquivo que o chamador vai gravar."""
    found = apk_problems(apk_path) + _config(config_path) + _settings(sections)
    if out_dir:
        found += _writable_dir(out_dir, "pasta de saida")
    if out_file:
        found += _out_file(out_file)
    return found + _crosscheck(sections, out_dir, facts_dir)
