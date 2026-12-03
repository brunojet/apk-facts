"""Ajuda dos testes de filho orfao (Linux/macOS): um pai real roda process.run com uma ferramenta que dorme,
o teste mata o pai de um jeito e confere se a ferramenta morreu junto."""
import os
import subprocess
import sys
import tempfile
import textwrap
import time

SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "src"))


def start_parent(leaf_file, handle_signals):
    code = textwrap.dedent(f"""
        import sys
        sys.path.insert(0, {SRC!r})
        from apk_facts.tools import process
        from apk_facts.tools.android.locate import Tool
        if {handle_signals!r}:
            process.exit_on_signals()
        process.run(Tool("sleeper", ["sh", "-c", "echo $$ > {leaf_file}; exec sleep 60"], "x"), [], timeout=120)
    """)
    return subprocess.Popen([sys.executable, "-c", code])


def leaf_pid(path):
    for _ in range(100):
        if os.path.exists(path):
            with open(path) as f:
                text = f.read().strip()
            if text:
                return int(text)
        time.sleep(0.1)
    raise AssertionError("a ferramenta nao subiu")


def alive(pid):
    time.sleep(0.5)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False


def leaf_survives(kill_parent, handle_signals=True):
    """Sobe o pai, espera a ferramenta, chama kill_parent(pai) e diz se a ferramenta sobreviveu
    (se sobreviveu, mata, para nao sujar a maquina)."""
    with tempfile.TemporaryDirectory() as tmp:
        leaf_file = os.path.join(tmp, "leaf.pid")
        parent = start_parent(leaf_file, handle_signals)
        try:
            pid = leaf_pid(leaf_file)
            kill_parent(parent)
            parent.wait(10)
            survived = alive(pid)
            if survived:
                os.kill(pid, 9)
            return survived, parent.returncode
        finally:
            parent.kill()
            parent.wait()
