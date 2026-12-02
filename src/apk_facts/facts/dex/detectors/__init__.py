"""Regras da passada pelo DEX: cada modulo e um detector (interface em apk_facts.tools.dexlib2.engine.Detector).

O motor (tools/dexlib2/engine.py) nao importa este pacote. Quem junta os dois e apk_facts.facts.dex.dexpass, chamando `build`.
Para um novo fato do DEX: crie o modulo com a classe que implementa Detector e inclua-a em DETECTORS."""
from .byte_arrays import ByteArrays
from .calls import Calls
from .classes import Classes
from .constants import Constants
from .strings import Strings

# a ordem define a ordem das chaves em `stats`
DETECTORS = (Classes, Calls, Strings, ByteArrays, Constants)


def build(cfg, jv):
    """cfg: configuracao de alvos; jv: classes da dexlib2 ja carregadas na JVM (Opcode, ReferenceType)."""
    return [d(cfg, jv) for d in DETECTORS]
