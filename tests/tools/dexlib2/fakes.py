"""Objetos falsos da dexlib2 para testar o motor sem JVM."""
from apk_facts.tools.dexlib2.engine import Site


class Obj:
    """Cada argumento nomeado vira um metodo getX(); `text` e o que str(obj) devolve (como o toString Java)."""

    def __init__(self, text=None, **kw):
        self._text = text
        for k, v in kw.items():
            setattr(self, "get" + k[0].upper() + k[1:], (lambda v=v: v))

    def __str__(self):
        return self._text if self._text is not None else object.__str__(self)


class JList(list):
    """Lista Java: tem size()."""

    def size(self):
        return len(self)


def site(dex="classes.dex", cls="La/App;", name="run", params=(), ret="V"):
    return Site(dex, cls, Obj(name=name, parameterTypes=list(params), returnType=ret))
