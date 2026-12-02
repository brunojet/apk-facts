"""run(tool, args): roda uma ferramenta externa com timeout, limite de saida, erro explicito e pico de memoria.

APK e entrada hostil. Ferramenta que trava, gera saida sem fim ou termina com erro vira ToolError,
e o fato e gravado com ok=false (o gate trata como ERRO = REPROVADO). O ciclo de vida do processo
(matar a arvore, esperar, medir memoria) fica em ChildProcess."""
import os
import tempfile
import threading
import time
from dataclasses import dataclass

from .child import ChildProcess

_TICK = 0.2


def _env_int(name, default):
    """Inteiro > 0 da variavel de ambiente (lido a cada chamada); valor invalido -> ValueError com o nome."""
    v = os.environ.get(name, str(default)).strip()
    if not v.isdigit() or int(v) < 1:
        raise ValueError(f"{name} invalido: {v!r} (esperado inteiro > 0)")
    return int(v)


def default_timeout():
    """Segundos ate matar a ferramenta: APK_FACTS_TIMEOUT (padrao 300)."""
    return _env_int("APK_FACTS_TIMEOUT", 300)


def default_max_output():
    """Bytes de saida (stdout + stderr) ate matar a ferramenta: APK_FACTS_MAX_OUTPUT_MB (padrao 256)."""
    return _env_int("APK_FACTS_MAX_OUTPUT_MB", 256) * 1024 * 1024


TAIL_CHARS = 4000  # quanto do fim de stdout/stderr vai para o relatorio quando a ferramenta falha


class ToolError(RuntimeError):
    """Falha de ferramenta externa, com o que for preciso para entender o erro sem rodar de novo.

    reason: "exit_code" (terminou com codigo != 0), "timeout" ou "output_limit" (morta pelo vigia)."""

    def __init__(self, tool, reason, message, returncode=None, stdout="", stderr="", seconds=None):
        super().__init__(f"{tool}: {message}")
        self.tool, self.reason, self.returncode, self.seconds = tool, reason, returncode, seconds
        self.stdout_tail, self.stderr_tail = tail(stdout), tail(stderr)

    def detail(self):
        return {"type": "ToolError", "tool": self.tool, "reason": self.reason, "message": str(self),
                "returncode": self.returncode, "seconds": self.seconds,
                "stdout_tail": self.stdout_tail, "stderr_tail": self.stderr_tail}


def tail(text, limit=TAIL_CHARS):
    """Ultimas linhas inteiras de `text` que cabem em `limit` caracteres (nunca corta linha no meio,
    exceto se a ultima linha sozinha passar do limite). Quebra de linha do Windows vira \\n."""
    text = text.replace("\r\n", "\n").rstrip()
    if len(text) <= limit:
        return text
    cut = text[-limit:]
    nl = cut.find("\n")
    return cut[nl + 1:] if 0 <= nl < len(cut) - 1 else cut


def _size(f):
    return os.fstat(f.fileno()).st_size


def _read_end(f, limit=TAIL_CHARS):
    f.seek(max(0, _size(f) - limit * 4))  # ate 4 bytes por caractere em UTF-8
    return f.read().decode("utf-8", "replace")


def last_line(text):
    """Ultima linha nao vazia: em traceback Python e a excecao; em geral, a mensagem final."""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    return lines[-1] if lines else ""


@dataclass
class Result:
    returncode: int
    stdout: str
    stderr: str
    seconds: float
    peak_rss_mb: object  # int, ou None quando o sistema nao informa


def _env(tool):
    env = dict(os.environ)
    for k in ("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS"):
        env.pop(k, None)  # opcoes externas nao entram na JVM das ferramentas
    env.update(tool.env)
    return env


def run(tool, args, timeout=None, max_output=None, check=True):
    """Roda a ferramenta e devolve Result. stdout e stderr vao para arquivos temporarios; o limite de
    saida e o tempo sao vigiados durante a execucao, e estourar qualquer um mata a arvore inteira.
    Sem timeout/max_output: default_timeout() / default_max_output()."""
    timeout = default_timeout() if timeout is None else timeout
    max_output = default_max_output() if max_output is None else max_output
    started = time.time()
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        with ChildProcess(tool.argv + list(args), env=_env(tool), stdout=out, stderr=err) as child:
            why = []
            stop = threading.Event()

            def watch():
                while not stop.wait(_TICK):
                    if time.time() - started > timeout:
                        why.append(("timeout", f"tempo limite de {timeout}s excedido"))
                    elif _size(out) + _size(err) > max_output:
                        why.append(("output_limit", f"saida (stdout + stderr) acima de {max_output} bytes"))
                    else:
                        continue
                    child.kill()
                    return

            watcher = threading.Thread(target=watch, daemon=True)
            watcher.start()
            try:
                child.wait()
            finally:
                stop.set()
                watcher.join()
        seconds = round(time.time() - started, 2)
        if why:  # morta pelo vigia: le so o fim da saida (pode ter centenas de MB)
            reason, message = why[0]
            raise ToolError(tool.name, reason, message, child.returncode, _read_end(out), _read_end(err), seconds)
        out.seek(0)
        err.seek(0)
        stdout = out.read().decode("utf-8", "replace")
        stderr = err.read().decode("utf-8", "replace")
    res = Result(child.returncode, stdout, stderr, seconds, child.peak_rss_mb)
    if check and res.returncode != 0:
        raise ToolError(tool.name, "exit_code",
                        f"terminou com codigo {res.returncode}: {last_line(stderr) or last_line(stdout)}",
                        res.returncode, stdout, stderr, seconds)
    return res
