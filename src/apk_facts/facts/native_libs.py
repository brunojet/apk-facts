"""Fato `native_libs`: cada arquivo ELF do APK, em qualquer caminho (magic 7f454c46), lido com o
llvm-readelf e o llvm-nm do NDK (tools.android.llvm). Do nm guardamos os exports JNI (`Java_*`,
`JNI_OnLoad`, `JNI_OnUnload`), a contagem de simbolos definidos e os importados."""
from ..envelope import Extraction, tool_record_runs
from ..tools import apkzip
from ..tools.android import llvm, locate

NAME = "native_libs"
LIMITS = ["exports Java_* ausentes nao provam ausencia de JNI: registro dinamico (RegisterNatives) nao gera export",
          "llvm-readelf/llvm-nm com codigo != 0 ou saida ilegivel numa biblioteca NAO viram erro do fato (uma .so "
          "ruim nao apaga as outras): cada uma vira issue (status partial); count=0 com status complete = sem ELF"]

ELF_MAGIC = b"\x7fELF"
JNI_NAMES = ("JNI_OnLoad", "JNI_OnUnload")


def jni_exports(defined):
    return sorted(n for n in defined if n.startswith("Java_") or n in JNI_NAMES)


def library_record(name, size, elf, nm):
    """Uma .so: o que o readelf e o nm disseram, com o caminho DENTRO do APK (nao o temporario)."""
    if elf.elf is not None and "FileSummary" in elf.elf:
        elf.elf["FileSummary"]["File"] = name
    return {"name": name, "size": size,
            "readelf": elf.elf, "readelf_exit_code": elf.exit_code, "readelf_stderr": elf.stderr,
            "symbols": {"jni_exports": jni_exports(nm.defined), "defined_count": len(nm.defined),
                        "imported": nm.imported, "exit_code": nm.exit_code}}


def library_issues(name, elf, nm):
    """Itens desta biblioteca que ficaram sem leitura: readelf/nm com codigo != 0 ou JSON do readelf ilegivel."""
    issues = []
    if elf.exit_code != 0 or elf.elf is None:
        issues.append(_issue(name, "llvm-readelf", elf.exit_code, elf.stderr))
    if nm.exit_code != 0:
        issues.append(_issue(name, "llvm-nm", nm.exit_code, nm.stderr))
    return issues


def _issue(item, tool, returncode, stderr):
    return {"item": item, "tool": tool, "reason": "exit_code" if returncode else "unreadable_output",
            "returncode": returncode, "stderr_tail": stderr}


def extract(ctx):
    readelf_tool, nm_tool = locate.llvm_readelf(), locate.llvm_nm()
    libs, issues, readelf_runs, nm_runs = [], [], [], []
    with apkzip.open_apk(ctx.apk_path) as apk:
        for e in apk.entries:
            if e.head(4) != ELF_MAGIC:
                continue
            with e.extracted() as path:
                elf = llvm.readelf(readelf_tool, path)
                nm = llvm.nm(nm_tool, path)
            readelf_runs += elf.runs
            nm_runs.append(nm.run)
            libs.append(library_record(e.name, e.size, elf, nm))
            issues += library_issues(e.name, elf, nm)
    tools = [tool_record_runs(readelf_tool, readelf_runs), tool_record_runs(nm_tool, nm_runs)]
    return Extraction({"libraries": libs, "count": len(libs)}, tools, issues)
