"""Linux/macOS: o filho abre uma sessao propria, entao o grupo de processos (pgid == pid do filho) contem
ele e todos os descendentes que nao sairem do grupo de proposito. killpg mata o grupo inteiro."""
import os
import signal
import sys


def popen_kwargs():
    return {"start_new_session": True}


class Tree:
    def __init__(self, popen):
        self._popen = popen

    def kill(self):
        try:
            os.killpg(self._popen.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass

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
