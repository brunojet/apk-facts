"""Conferencia rapida do arquivo antes de rodar qualquer ferramenta: existe, e um zip legivel, respeita os
limites contra zip bomb e tem AndroidManifest.xml. Devolve a lista de problemas (vazia = ok)."""
import os
import zipfile

from .reader import ZipLimitError, check_limits

MANIFEST = "AndroidManifest.xml"


def apk_problems(path):
    if not os.path.exists(path):
        return [f"APK nao encontrado: {path}"]
    if not os.path.isfile(path):
        return [f"APK nao e um arquivo: {path}"]
    if os.path.getsize(path) == 0:
        return [f"APK vazio (0 bytes): {path}"]
    try:
        with zipfile.ZipFile(path) as z:
            names = {i.filename for i in check_limits(z)}
    except zipfile.BadZipFile:
        return [f"APK nao e um arquivo zip valido: {path}"]
    except ZipLimitError as e:
        return [f"APK recusado pelos limites de leitura: {e}"]
    except OSError as e:
        return [f"APK ilegivel: {e}"]
    if MANIFEST not in names:
        return [f"APK sem {MANIFEST} na raiz do zip: {path}"]
    return []
