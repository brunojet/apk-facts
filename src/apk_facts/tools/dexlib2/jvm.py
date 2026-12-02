"""Liga a JVM (JPype) com a dexlib2 e abre as DEX de um APK.

Usar SO dentro do processo filho (client.py): a JVM nao pode ser desligada e religada no mesmo processo.
-XX:+ExitOnOutOfMemoryError faz o estouro de heap encerrar o processo com codigo != 0."""
from types import SimpleNamespace

from .engine import js


def start(classpath, xmx):
    """Liga a JVM. -> classes da dexlib2 que o motor e os detectores usam (Opcode, ReferenceType)."""
    import jpype
    import jpype.imports  # noqa: F401
    jpype.startJVM(f"-Xmx{xmx}", "-XX:+ExitOnOutOfMemoryError", classpath=classpath, convertStrings=False)
    from com.android.tools.smali.dexlib2 import Opcode, ReferenceType
    return SimpleNamespace(Opcode=Opcode, ReferenceType=ReferenceType)


def open_dexes(apk_path, api_level):
    """-> [(nome da DEX, DexFile)] em ordem de nome (classes.dex, classes2.dex, ...)."""
    from com.android.tools.smali.dexlib2 import DexFileFactory, Opcodes
    from java.io import File
    container = DexFileFactory.loadDexContainer(File(apk_path), Opcodes.forApi(int(api_level)))
    names = sorted(js(n) for n in container.getDexEntryNames())
    return [(n, container.getEntry(n).getDexFile()) for n in names]
