"""APK de mentira (um zip) criado na hora para os testes que nao precisam de ferramenta."""
import zipfile

ELF_HEAD = b"\x7fELF" + b"\x00" * 12


def make(path, extra=None):
    """Zip com AndroidManifest.xml, classes.dex e uma .so (magic ELF). `extra`: {nome: bytes}."""
    entries = {"AndroidManifest.xml": b"<manifest/>", "classes.dex": b"dex\n035\x00",
               "lib/arm64-v8a/libx.so": ELF_HEAD}
    entries.update(extra or {})
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return path
