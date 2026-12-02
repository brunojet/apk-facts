"""Windows: duas redes para matar a arvore inteira.

1. Job Object: o filho entra num Job; o que ele criar entra no mesmo Job, e TerminateJobObject mata
   todos. Com KILL_ON_JOB_CLOSE, fechar o Job (ou o Python morrer) tambem mata.
2. Arvore pelo PID do pai (snapshot do sistema): pega quem escapa do Job. Ex.: o Python da Microsoft
   Store (e o launcher de venv que aponta para ele) cria o interpretador real FORA do Job do pai, mas
   o PID do pai fica registrado. So entra quem foi criado depois do pai (PID reaproveitado nao entra),
   e o handle de cada um e aberto antes de matar (o PID nao muda de dono no meio).

Limite: o filho entra no Job logo apos ser criado; um neto criado nesse intervalo de microssegundos
fica so com a rede 2."""
import ctypes
from collections import defaultdict
from ctypes import wintypes

_k32 = ctypes.WinDLL("kernel32", use_last_error=True)

_PROCESS_ACCESS = 0x0001 | 0x0100 | 0x0400 | 0x0010  # TERMINATE | SET_QUOTA | QUERY_INFORMATION | VM_READ
_TERMINATE_QUERY = 0x0001 | 0x1000                     # TERMINATE | QUERY_LIMITED_INFORMATION
_SNAPPROCESS = 0x00000002
_INVALID_HANDLE = wintypes.HANDLE(-1).value
_KILL_ON_JOB_CLOSE = 0x2000
_EXTENDED_LIMIT_INFORMATION = 9


class _BasicLimit(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD), ("SchedulingClass", wintypes.DWORD)]


class _ExtendedLimit(ctypes.Structure):
    _fields_ = [("BasicLimitInformation", _BasicLimit), ("IoInfo", ctypes.c_ulonglong * 6),
                ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]


class _MemoryCounters(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD), ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t), ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t), ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t), ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t)]


class _ProcessEntry(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", wintypes.DWORD),
                ("cntThreads", wintypes.DWORD), ("th32ParentProcessID", wintypes.DWORD),
                ("pcPriClassBase", wintypes.LONG), ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260)]


_k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
_k32.CreateToolhelp32Snapshot.argtypes = (wintypes.DWORD, wintypes.DWORD)
_k32.Process32FirstW.argtypes = (wintypes.HANDLE, ctypes.POINTER(_ProcessEntry))
_k32.Process32NextW.argtypes = (wintypes.HANDLE, ctypes.POINTER(_ProcessEntry))
_k32.GetProcessTimes.argtypes = (wintypes.HANDLE,) + (ctypes.POINTER(ctypes.c_ulonglong),) * 4
_k32.TerminateProcess.argtypes = (wintypes.HANDLE, wintypes.UINT)
_k32.OpenProcess.restype = wintypes.HANDLE
_k32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
_k32.CreateJobObjectW.restype = wintypes.HANDLE
_k32.CreateJobObjectW.argtypes = (wintypes.LPVOID, wintypes.LPCWSTR)
_k32.SetInformationJobObject.argtypes = (wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD)
_k32.AssignProcessToJobObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
_k32.TerminateJobObject.argtypes = (wintypes.HANDLE, wintypes.UINT)
_k32.CloseHandle.argtypes = (wintypes.HANDLE,)
_k32.K32GetProcessMemoryInfo.argtypes = (wintypes.HANDLE, ctypes.POINTER(_MemoryCounters), wintypes.DWORD)


def popen_kwargs():
    return {}


def _children_by_parent():
    snap = _k32.CreateToolhelp32Snapshot(_SNAPPROCESS, 0)
    out = defaultdict(list)
    if not snap or snap == _INVALID_HANDLE:
        return out
    try:
        e = _ProcessEntry()
        e.dwSize = ctypes.sizeof(e)
        ok = _k32.Process32FirstW(snap, ctypes.byref(e))
        while ok:
            out[e.th32ParentProcessID].append(e.th32ProcessID)
            ok = _k32.Process32NextW(snap, ctypes.byref(e))
    finally:
        _k32.CloseHandle(snap)
    return out


def _created(handle):
    c, x, k, u = (ctypes.c_ulonglong() for _ in range(4))
    if _k32.GetProcessTimes(handle, ctypes.byref(c), ctypes.byref(x), ctypes.byref(k), ctypes.byref(u)):
        return c.value
    return None


def _descendants(root_pid, root_handle):
    """Handles abertos de todos os descendentes de root, seguindo o PID do pai e exigindo que cada um
    tenha sido criado depois do proprio pai."""
    root_created = _created(root_handle) if root_handle else None
    if root_created is None:
        return []
    children, handles, queue = _children_by_parent(), [], [(root_pid, root_created)]
    while queue:
        pid, created = queue.pop()
        for cpid in children.get(pid, ()):
            h = _k32.OpenProcess(_TERMINATE_QUERY, False, cpid)
            if not h:
                continue
            c = _created(h)
            if c is None or c < created:  # PID reaproveitado: nao e descendente
                _k32.CloseHandle(h)
                continue
            handles.append(h)
            queue.append((cpid, c))
    return handles


class Tree:
    def __init__(self, popen):
        self._popen = popen
        # handle proprio: vale mesmo depois do fim do filho (para ler o pico de memoria)
        self._proc = _k32.OpenProcess(_PROCESS_ACCESS, False, popen.pid)
        self._job = _k32.CreateJobObjectW(None, None)
        self._in_job = False
        if self._proc and self._job:
            info = _ExtendedLimit()
            info.BasicLimitInformation.LimitFlags = _KILL_ON_JOB_CLOSE
            if _k32.SetInformationJobObject(self._job, _EXTENDED_LIMIT_INFORMATION, ctypes.byref(info),
                                            ctypes.sizeof(info)):
                self._in_job = bool(_k32.AssignProcessToJobObject(self._job, self._proc))

    def kill(self):
        found = _descendants(self._popen.pid, self._proc)  # antes de matar: a arvore ainda esta inteira
        if self._in_job:
            _k32.TerminateJobObject(self._job, 1)
        if self._proc:
            _k32.TerminateProcess(self._proc, 1)
        for h in found:
            _k32.TerminateProcess(h, 1)
            _k32.CloseHandle(h)

    def wait_exit(self):
        self._popen.wait()  # no Windows o Popen segura o handle: o PID nao e reaproveitado

    def reap(self):
        peak = None
        if self._proc:
            mc = _MemoryCounters()
            mc.cb = ctypes.sizeof(mc)
            if _k32.K32GetProcessMemoryInfo(self._proc, ctypes.byref(mc), mc.cb):
                peak = mc.PeakWorkingSetSize // (1024 * 1024)
        return self._popen.returncode, peak

    def close(self):
        for h in (self._job, self._proc):
            if h:
                _k32.CloseHandle(h)  # fechar o Job mata o que restou nele (KILL_ON_JOB_CLOSE)
        self._job = self._proc = None
