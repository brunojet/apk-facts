"""Leitura segura do APK (zip).

Limites contra zip bomb: acima deles a leitura ABORTA (ZipLimitError) e nada e lido. Conteudo lido em
blocos de 1 MB (nunca a entrada inteira na memoria). Extracao so para entry.bin numa subpasta temporaria
unica, numa pasta propria apagada no fim: o nome da entrada nunca vira caminho (sem zip slip)."""
import contextlib
import hashlib
import os
import shutil
import tempfile
import zipfile

MAX_ENTRIES = 100_000
MAX_UNCOMPRESSED = 2 * 1024 ** 3
MAX_ENTRY_RATIO = 200          # so vale para entradas acima de RATIO_MIN_SIZE descompactadas
RATIO_MIN_SIZE = 50 * 1024 ** 2
CHUNK = 1 << 20


class ZipLimitError(RuntimeError):
    pass


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def check_limits(z):
    """-> entradas (sem diretorios) de um ZipFile aberto, ou ZipLimitError."""
    infos = [i for i in z.infolist() if not i.is_dir()]
    if len(infos) > MAX_ENTRIES:
        raise ZipLimitError(f"zip com {len(infos)} entradas (limite {MAX_ENTRIES})")
    total = sum(i.file_size for i in infos)
    if total > MAX_UNCOMPRESSED:
        raise ZipLimitError(f"tamanho descompactado {total} acima do limite {MAX_UNCOMPRESSED}")
    for i in infos:
        if i.file_size > RATIO_MIN_SIZE and i.file_size / max(i.compress_size, 1) > MAX_ENTRY_RATIO:
            raise ZipLimitError(f"entrada {i.filename}: taxa de compressao acima de {MAX_ENTRY_RATIO}")
    return infos


class Entry:
    def __init__(self, apk, info):
        self._apk, self.info = apk, info
        self.name, self.size, self.compressed_size = info.filename, info.file_size, info.compress_size
        self.compression = info.compress_type

    def head(self, n):
        """Primeiros n bytes (ex.: magic)."""
        with self._apk.zip.open(self.info) as f:
            return f.read(n)

    def digest(self, head=4):
        """-> (sha256 hex, primeiros `head` bytes), lendo a entrada uma vez, em blocos."""
        h, first = hashlib.sha256(), b""
        with self._apk.zip.open(self.info) as f:
            for chunk in iter(lambda: f.read(CHUNK), b""):
                if not first:
                    first = chunk[:head]
                h.update(chunk)
        return h.hexdigest(), first

    @contextlib.contextmanager
    def extracted(self):
        """Caminho de um arquivo temporario com o conteudo: <subpasta unica>/entry.bin (o nome da entrada nunca
        vira caminho). Subpasta e arquivo sao apagados ao sair."""
        work = tempfile.mkdtemp(prefix="entry-", dir=self._apk.tmpdir())
        path = os.path.join(work, "entry.bin")
        try:
            with self._apk.zip.open(self.info) as src, open(path, "wb") as dst:
                shutil.copyfileobj(src, dst, CHUNK)
            yield path
        finally:
            shutil.rmtree(work, ignore_errors=True)


class ApkZip:
    def __init__(self, path):
        self.zip = zipfile.ZipFile(path)
        self._tmp = None
        try:
            self.entries = [Entry(self, i) for i in check_limits(self.zip)]
        except BaseException:
            self.zip.close()
            raise

    def tmpdir(self):
        if self._tmp is None:
            self._tmp = tempfile.mkdtemp(prefix="apkfacts-zip-")
        return self._tmp

    def close(self):
        self.zip.close()
        if self._tmp:
            shutil.rmtree(self._tmp, ignore_errors=True)
            self._tmp = None


@contextlib.contextmanager
def open_apk(path):
    apk = ApkZip(path)
    try:
        yield apk
    finally:
        apk.close()
