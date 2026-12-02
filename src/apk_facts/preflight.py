"""Conferencia das entradas ANTES de qualquer ferramenta (fast-exit).

APK inexistente, que nao e zip ou sem manifest, configuracao invalida ou pasta de saida sem permissao
de escrita param tudo aqui, com mensagem clara, em vez de virar dez erros de ferramenta pela metade."""
import json
import os
import tempfile

from .facts.dex.targets import config_problems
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


def problems(apk_path, config_path, sections, out_dir=None, facts_dir=None):
    """-> lista de problemas (vazia = pode rodar)."""
    found = apk_problems(apk_path) + _config(config_path)
    if out_dir:
        found += _writable_dir(out_dir, "pasta de saida")
    if "crosscheck" in sections and "calls" not in sections:
        calls = os.path.join(facts_dir or out_dir or "", "calls.json")
        if not (facts_dir or out_dir) or not os.path.isfile(calls):
            found.append(f"crosscheck precisa do calls.json do mesmo APK (nao achei {calls or 'calls.json'})")
    return found
