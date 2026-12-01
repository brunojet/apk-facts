"""Execucao das ferramentas externas: timeout, limite de saida, erro explicito e pico de memoria.

APK e entrada hostil. Ferramenta que trava, gera saida sem fim ou termina com erro vira ToolError,
e o fato e gravado com ok=false (o gate trata como ERRO = REPROVADO)."""
import os
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass

DEFAULT_TIMEOUT = int(os.environ.get("APK_FACTS_TIMEOUT", "300"))
DEFAULT_MAX_OUTPUT = int(os.environ.get("APK_FACTS_MAX_OUTPUT_MB", "256")) * 1024 * 1024


class ToolError(RuntimeError):
    pass


@dataclass
class Result:
    returncode: int
    stdout: str
    stderr: str
    seconds: float
    peak_rss_mb: object  # int, ou None quando o sistema nao informa (Windows)


def _env(tool):
    env = dict(os.environ)
    for k in ("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS"):
        env.pop(k, None)  # opcoes externas nao entram na JVM das ferramentas
    env.update(tool.env)
    return env


def run(tool, args, timeout=DEFAULT_TIMEOUT, max_output=DEFAULT_MAX_OUTPUT, check=True):
    """Roda a ferramenta e devolve Result. stdout vai para arquivo temporario (limite checado no fim
    e durante a execucao), stderr idem."""
    argv = tool.argv + list(args)
    started = time.time()
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        proc = subprocess.Popen(argv, stdout=out, stderr=err, stdin=subprocess.DEVNULL, env=_env(tool))
        killed = {"why": None}

        def _watch():
            while proc.poll() is None:
                if time.time() - started > timeout:
                    killed["why"] = f"tempo limite de {timeout}s excedido"
                    proc.kill()
                    return
                try:
                    if os.fstat(out.fileno()).st_size > max_output:
                        killed["why"] = f"saida acima de {max_output} bytes"
                        proc.kill()
                        return
                except OSError:
                    pass
                time.sleep(0.2)

        watcher = threading.Thread(target=_watch, daemon=True)
        watcher.start()
        peak = None
        if hasattr(os, "wait4"):
            _, status, ru = os.wait4(proc.pid, 0)
            proc.returncode = os.waitstatus_to_exitcode(status)
            peak = ru.ru_maxrss // 1024  # Linux: KB
        else:
            proc.wait()
        watcher.join()
        if killed["why"]:
            raise ToolError(f"{tool.name}: {killed['why']}")
        out.seek(0)
        err.seek(0)
        stdout = out.read().decode("utf-8", "replace")
        stderr = err.read().decode("utf-8", "replace")
    res = Result(proc.returncode, stdout, stderr, round(time.time() - started, 2), peak)
    if check and res.returncode != 0:
        tail = (stderr.strip() or stdout.strip())[-500:]
        raise ToolError(f"{tool.name} terminou com codigo {res.returncode}: {tail}")
    return res
