"""Objetos falsos para testar os detectores sem JVM (os genericos da dexlib2 vem de tests/tools/dexlib2)."""
from types import SimpleNamespace

from apk_facts.facts.dex.detectors.calls import INVOKES

from ...tools.dexlib2.fakes import JList, Obj, site  # noqa: F401  (reexportados para os testes dos detectores)


def jv():
    """Substituto das classes da dexlib2 que os detectores recebem: os opcodes viram os proprios nomes."""
    names = INVOKES + ("CONST_STRING", "CONST_STRING_JUMBO", "ARRAY_PAYLOAD")
    return SimpleNamespace(Opcode=SimpleNamespace(**{n: n for n in names}),
                           ReferenceType=SimpleNamespace(METHOD="METHOD"))


def method_ref(cls, name, sig="()V"):
    return Obj(f"{cls}->{name}{sig}", definingClass=cls, name=name)


def dex_with(method_refs=(), strings=()):
    """DexFile com a tabela de referencias de metodo e a de strings."""
    d = Obj(stringReferences=[Obj(string=s) for s in strings])
    refs = list(method_refs)
    d.getReferences = lambda kind: refs  # na dexlib2 recebe o tipo de referencia
    return d
