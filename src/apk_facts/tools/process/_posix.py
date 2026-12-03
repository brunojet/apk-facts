"""Linux/macOS: o filho abre uma sessao propria, entao o grupo de processos (pgid == pid do filho) contem
ele e todos os descendentes que nao sairem do grupo de proposito. killpg mata o grupo inteiro.

Pai morto sem chance de limpar (SIGKILL, OOM killer): no Linux o filho nasce com PR_SET_PDEATHSIG=SIGKILL
e morre junto (vale depois do exec; netos que o filho criar nao herdam). No macOS nao ha equivalente."""
import contextlib
import ctypes
import os
import signal
import sys

PR_SET_PDEATHSIG = 1


def _die_with_parent():
    """Funcao para o filho rodar entre fork e exec: SIGKILL quando o pai morrer. A libc e resolvida aqui,
    no pai, para o filho nao carregar biblioteca depois do fork."""
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    parent = os.getpid()

    def arm():
        prctl(PR_SET_PDEATHSIG, signal.SIGKILL)
        if os.getppid() != parent:  # o pai morreu antes do prctl: ninguem mais mataria este filho
            os._exit(1)
    return arm


def popen_kwargs():
    kwargs = {"start_new_session": True}
    if sys.platform.startswith("linux"):
        kwargs["preexec_fn"] = _die_with_parent()
    return kwargs


class Tree:
    def __init__(self, popen):
        self._popen = popen

    def kill(self):
        with contextlib.suppress(ProcessLookupError, PermissionError):  # o grupo ja acabou
            os.killpg(self._popen.pid, signal.SIGKILL)

    def wait_exit(self):
        """Bloqueia ate o filho terminar sem recolhe-lo (WNOWAIT): o PID/pgid continua reservado."""
        if hasattr(os, "waitid"):
            os.waitid(os.P_PID, self._popen.pid, os.WEXITED | os.WNOWAIT)

    def reap(self):
        _, status, ru = os.wait4(self._popen.pid, 0)
        code = os.waitstatus_to_exitcode(status)
        self._popen.returncode = code  # o Popen nao tenta recolher de novo
        unit = 1024 * 1024 if sys.platform == "darwin" else 1024  # ru_maxrss: bytes no macOS, KB no Linux
        return code, ru.ru_maxrss // unit

    def close(self):
        pass
