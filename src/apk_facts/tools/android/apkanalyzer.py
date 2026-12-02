"""apkanalyzer (cmdline-tools): manifest e lista de referencias do DEX."""
from .. import process


def manifest_print(tool, apk_path):
    """-> process.Result; stdout = AndroidManifest.xml decodificado (texto XML)."""
    return process.run(tool, ["manifest", "print", apk_path])


def dex_packages(tool, apk_path):
    """-> (metodos referenciados {(classe, metodo)}, classes referenciadas {classe}, process.Result)"""
    res = process.run(tool, ["dex", "packages", apk_path])
    methods, classes = references(res.stdout)
    return methods, classes, res


def references(text):
    """Saida de `dex packages` -> (metodos referenciados {(classe, metodo)}, classes referenciadas {classe}).
    Linhas "M r ..." = metodo referenciado e nao definido no APK; "C r ..." = classe. Tipos array (X[])
    ficam de fora."""
    methods, classes = set(), set()
    for line in text.splitlines():
        cols = line.split("\t")
        if len(cols) < 4:
            continue
        kind = cols[0].split()
        if len(kind) < 2 or kind[1] != "r":
            continue
        name = cols[-1]
        if kind[0] == "C":
            if not name.endswith("[]"):
                classes.add(name)
        elif kind[0] == "M" and "(" in name:
            cls = name.split(" ", 1)[0]
            meth = name.split("(", 1)[0].rsplit(" ", 1)[-1]
            methods.add((cls, meth))
    return methods, classes
