"""Fato `native_libs`: cada arquivo ELF do APK, lido com as ferramentas LLVM do NDK.

- `llvm-readelf --elf-output-style=JSON --file-header --needed-libs --notes`: guardado como a ferramenta
  entrega (cabecalho, NEEDED, build-id).
- `llvm-nm -D --format=posix`: simbolos dinamicos ("nome tipo valor tamanho"). Guardamos os exports
  `Java_*`/`JNI_OnLoad` (definidos) e os simbolos importados (tipo U).
Entram todos os arquivos com magic ELF (7f454c46), em qualquer caminho do APK."""
import json
import os
import shutil
import tempfile
import zipfile

from .. import proc, toolchain
from ..common import tool_record
from .files import check_limits

NAME = "native_libs"
LIMITS = ["exports Java_* ausentes nao provam ausencia de JNI: registro dinamico (RegisterNatives) nao gera export"]

ELF_MAGIC = b"\x7fELF"


def _nm(tool, path):
    res = proc.run(tool, ["-D", "--format=posix", path], check=False)
    defined, imported = [], []
    for line in res.stdout.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        name, kind = parts[0], parts[1]
        if kind == "U":
            imported.append(name)
        elif kind != "w" and kind != "v":
            defined.append(name)
    jni = sorted(n for n in defined if n.startswith("Java_") or n in ("JNI_OnLoad", "JNI_OnUnload"))
    return {"jni_exports": jni, "defined_count": len(defined), "imported": sorted(set(imported)),
            "exit_code": res.returncode}, res


def extract(ctx):
    readelf, nm = toolchain.llvm_readelf(), toolchain.llvm_nm()
    libs, runs = [], {"llvm-readelf": [], "llvm-nm": []}
    tmp = tempfile.mkdtemp(prefix="apkfacts-elf-")
    try:
        with zipfile.ZipFile(ctx.apk_path) as z:
            for info in check_limits(z):
                with z.open(info) as f:
                    if f.read(4) != ELF_MAGIC:
                        continue
                path = os.path.join(tmp, "lib.so")
                with z.open(info) as src, open(path, "wb") as dst:
                    shutil.copyfileobj(src, dst, 1 << 20)
                r = proc.run(readelf, ["--elf-output-style=JSON", "--file-header", "--needed-libs", "--notes", path],
                             check=False)
                try:
                    elf = json.loads(r.stdout)[0] if r.stdout.strip() else None
                except json.JSONDecodeError:
                    elf = None
                if elf and "FileSummary" in elf:
                    elf["FileSummary"]["File"] = info.filename
                syms, nr = _nm(nm, path)
                runs["llvm-readelf"].append(r)
                runs["llvm-nm"].append(nr)
                libs.append({"name": info.filename, "size": info.file_size,
                             "readelf": elf, "readelf_exit_code": r.returncode,
                             "readelf_stderr": r.stderr.strip()[-500:] or None, "symbols": syms})
                os.remove(path)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    tools = []
    for tool in (readelf, nm):
        rs = runs[tool.name]
        rec = tool_record(tool)
        rec["runs"] = len(rs)
        rec["seconds"] = round(sum(r.seconds for r in rs), 2)
        peaks = [r.peak_rss_mb for r in rs if r.peak_rss_mb is not None]
        rec["peak_rss_mb"] = max(peaks) if peaks else None
        tools.append(rec)
    return {"libraries": libs, "count": len(libs)}, tools
