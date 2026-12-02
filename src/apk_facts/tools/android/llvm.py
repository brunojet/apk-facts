"""llvm-readelf e llvm-nm (NDK) sobre um arquivo ELF.

- readelf: `--elf-output-style=JSON --file-header --notes` (cabecalho, build-id) guardado como a
  ferramenta entrega. NEEDED vem de `--needed-libs` em TEXTO e entra como `NeededLibraries` (lista): no
  JSON o llvm-readelf (NDK 26) escreve os nomes sem aspas, JSON invalido.
- nm: `-D --format=posix` (simbolos dinamicos "nome tipo valor tamanho")."""
import json
from dataclasses import dataclass

from .. import process


@dataclass
class ReadElf:
    elf: object       # dict do JSON (com NeededLibraries), ou None se a saida nao for o JSON esperado
    exit_code: int    # o maior entre as duas chamadas
    stderr: object    # ultimos 500 caracteres, ou None
    runs: list        # process.Result de cada chamada


@dataclass
class Nm:
    defined: list     # simbolos definidos (sem os fracos w/v)
    imported: list    # simbolos importados (tipo U), sem repeticao, ordenados
    exit_code: int
    run: object
    stderr: object = None  # ultimos 500 caracteres, ou None


def needed_libs(text):
    """Saida de `llvm-readelf --needed-libs` (texto) -> lista de nomes."""
    out, inside = [], False
    for s in (line.strip() for line in text.splitlines()):
        if s.startswith("NeededLibraries ["):
            inside = True
        elif s == "]":
            inside = False
        elif inside and s:
            out.append(s)
    return out


def _first_object(text):
    """JSON do readelf ([{...}] por arquivo) -> o primeiro objeto, ou None se a saida nao tiver esse formato."""
    try:
        doc = json.loads(text) if text.strip() else None
    except json.JSONDecodeError:
        return None
    first = doc[0] if isinstance(doc, list) and doc else doc
    return first if isinstance(first, dict) else None


def readelf(tool, path):
    r = process.run(tool, ["--elf-output-style=JSON", "--file-header", "--notes", path], check=False)
    rn = process.run(tool, ["--needed-libs", path], check=False)
    elf = _first_object(r.stdout)
    if elf is not None:
        elf["NeededLibraries"] = needed_libs(rn.stdout)
    return ReadElf(elf, max(r.returncode, rn.returncode), (r.stderr + rn.stderr).strip()[-500:] or None, [r, rn])


def parse_nm(text):
    """Saida de `nm -D --format=posix` -> (definidos, importados)."""
    defined, imported = [], []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        name, kind = parts[0], parts[1]
        if kind == "U":
            imported.append(name)
        elif kind not in ("w", "v"):
            defined.append(name)
    return defined, sorted(set(imported))


def nm(tool, path):
    res = process.run(tool, ["-D", "--format=posix", path], check=False)
    defined, imported = parse_nm(res.stdout)
    return Nm(defined, imported, res.returncode, res, res.stderr.strip()[-500:] or None)
