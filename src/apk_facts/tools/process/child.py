"""ChildProcess: um processo filho e todos os seus descendentes, nos dois sistemas.

Garantias:
- a arvore inteira morre em kill() (timeout, saida demais) e ao sair do `with` (fim normal, erro ou
  Ctrl+C): nenhum neto fica orfao rodando;
- so uma thread recolhe o processo (wait), e kill() vindo de outra thread nunca atinge um PID ja
  liberado (o filho continua segurando o PID ate a varredura final);
- pico de memoria do filho: Linux/macOS pelo rusage, Windows pelo working set.
"""
import os
import subprocess
import threading

if os.name == "nt":
    from . import _windows as _platform
else:
    from . import _posix as _platform


class ChildProcess:
    def __init__(self, argv, env=None, stdout=None, stderr=None):
        # argv em lista e sem shell: nenhum texto (ex.: caminho do APK) vira comando (CWE-78 nao se aplica)
        self._popen = subprocess.Popen(  # noqa: S603  # nosec B603
            argv, stdout=stdout, stderr=stderr, stdin=subprocess.DEVNULL, env=env, **_platform.popen_kwargs())
        self._tree = _platform.Tree(self._popen)
        self._lock = threading.Lock()
        self._exited = False
        self.returncode = None
        self.peak_rss_mb = None

    @property
    def pid(self):
        return self._popen.pid

    def kill(self):
        """Mata o filho e os descendentes. Pode ser chamado de qualquer thread, inclusive depois do fim."""
        with self._lock:
            if not self._exited:
                self._tree.kill()

    def wait(self):
        """Espera o filho terminar, mata os descendentes que sobraram e recolhe o filho. Devolve o codigo."""
        if self.returncode is not None:
            return self.returncode
        self._tree.wait_exit()  # terminou, mas o PID continua reservado
        with self._lock:
            self._exited = True
            self._tree.kill()  # varre netos orfaos enquanto o PID do filho ainda e dele
        self.returncode, self.peak_rss_mb = self._tree.reap()
        return self.returncode

    def close(self):
        try:
            if self.returncode is None:
                self.kill()
                self.wait()
        finally:
            self._tree.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False
