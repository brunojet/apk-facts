"""Fato `native_libs`: cada arquivo ELF do APK, em qualquer caminho (magic 7f454c46), lido com o
llvm-readelf e o llvm-nm do NDK (tools.android.llvm). Do nm guardamos os exports JNI (`Java_*`,
`JNI_OnLoad`, `JNI_OnUnload`), a contagem de simbolos definidos e os importados."""
from ..envelope import tool_record_runs
from ..tools import apkzip
from ..tools.android import llvm, locate

NAME = "native_libs"
LIMITS = ["exports Java_* ausentes nao provam ausencia de JNI: registro dinamico (RegisterNatives) nao gera export",
          "llvm-readelf/llvm-nm com codigo != 0 NAO viram erro do fato (uma .so ruim nao apaga as outras): "
          "ficam em readelf_exit_code e symbols.exit_code de cada biblioteca (readelf=null sem saida legivel)"]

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


def extract(ctx):
    readelf_tool, nm_tool = locate.llvm_readelf(), locate.llvm_nm()
    libs, readelf_runs, nm_runs = [], [], []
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
    return {"libraries": libs, "count": len(libs)}, [tool_record_runs(readelf_tool, readelf_runs),
                                                      tool_record_runs(nm_tool, nm_runs)]
