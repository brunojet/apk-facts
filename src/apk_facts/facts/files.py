"""Fato `files`: conteudo do APK lido com zipfile (biblioteca padrao).

Para cada entrada: nome, tamanhos, metodo de compressao, sha256 e os 4 primeiros bytes (magic, em hex).
Limites contra zip bomb: acima deles a extracao ABORTA (erro), nada e classificado."""
import hashlib
import zipfile

NAME = "files"
LIMITS = []

MAX_ENTRIES = 100_000
MAX_UNCOMPRESSED = 2 * 1024 ** 3
MAX_ENTRY_RATIO = 200          # so vale para entradas acima de 50 MB descompactadas
RATIO_MIN_SIZE = 50 * 1024 ** 2


def check_limits(z):
    infos = [i for i in z.infolist() if not i.is_dir()]
    if len(infos) > MAX_ENTRIES:
        raise RuntimeError(f"zip com {len(infos)} entradas (limite {MAX_ENTRIES})")
    total = sum(i.file_size for i in infos)
    if total > MAX_UNCOMPRESSED:
        raise RuntimeError(f"tamanho descompactado {total} acima do limite {MAX_UNCOMPRESSED}")
    for i in infos:
        if i.file_size > RATIO_MIN_SIZE and i.file_size / max(i.compress_size, 1) > MAX_ENTRY_RATIO:
            raise RuntimeError(f"entrada {i.filename}: taxa de compressao acima de {MAX_ENTRY_RATIO}")
    return infos


def extract(ctx):
    with zipfile.ZipFile(ctx.apk_path) as z:
        infos = check_limits(z)
        entries = []
        for i in infos:
            h = hashlib.sha256()
            head = b""
            with z.open(i) as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    if not head:
                        head = chunk[:4]
                    h.update(chunk)
            entries.append({"name": i.filename, "size": i.file_size, "compressed_size": i.compress_size,
                            "compression": i.compress_type, "sha256": h.hexdigest(), "magic": head.hex()})
    return {"entries": entries, "count": len(entries), "uncompressed_total": sum(e["size"] for e in entries)}, []
