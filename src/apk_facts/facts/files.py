"""Fato `files`: cada entrada do APK com nome, tamanhos, metodo de compressao, sha256 e os 4 primeiros
bytes (magic, em hex). A leitura segura (limites contra zip bomb) fica em tools.apkzip."""
from ..envelope import Extraction
from ..tools import apkzip

NAME = "files"
LIMITS = []


def extract(ctx):
    entries = []
    with apkzip.open_apk(ctx.apk_path) as apk:
        for e in apk.entries:
            sha256, magic = e.digest(head=4)
            entries.append({"name": e.name, "size": e.size, "compressed_size": e.compressed_size,
                            "compression": e.compression, "sha256": sha256, "magic": magic.hex()})
    return Extraction({"entries": entries, "count": len(entries),
                       "uncompressed_total": sum(e["size"] for e in entries)})
