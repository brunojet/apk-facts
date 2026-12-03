"""Blocos prontos para detectores do tipo "procura na tabela da DEX e conta onde aparece". Sem regra de negocio:
o detector diz o que procurar e o que guardar em cada achado; aqui fica so a mecanica.

  TableIndexed  index() pela tabela da DEX: guarda o que achou em `wanted`, conta para dex_stats e so pede o
                loop de instrucoes se achou algo
  SiteCounter   soma ocorrencias por local (DEX, classe, metodo, prototipo, valor), com `count` em cada achado
"""
from abc import ABC, abstractmethod

from .engine import Detector


class TableIndexed(Detector, ABC):
    """Detector que consulta a tabela de cada DEX antes do loop de instrucoes.

    A subclasse define STAT_KEY (nome do numero em dex_stats: quantos alvos a tabela tem) e find_in_table.
    No loop, `wanted` tem o que find_in_table devolveu para a DEX atual."""
    STAT_KEY = None

    def __init__(self):
        if not self.STAT_KEY:
            raise TypeError(f"{type(self).__name__} precisa definir STAT_KEY (nome do numero em dex_stats)")
        self.wanted = {}
        self._in_table = {}

    @abstractmethod
    def find_in_table(self, dexfile):
        """-> {chave procurada no loop: o que o detector precisa dela}; vazio = DEX sem alvo."""

    def index(self, dex, dexfile):
        self.wanted = self.find_in_table(dexfile)
        self._in_table[dex] = len(self.wanted)
        return bool(self.wanted)

    def dex_stats(self, dex):
        return {self.STAT_KEY: self._in_table.get(dex, 0)}


class SiteCounter:
    """Achados por local + valor; o mesmo valor de novo no mesmo metodo so soma `count`."""

    def __init__(self):
        self._entries = {}

    def add(self, site, value, make_entry):
        """make_entry() monta o achado so na primeira ocorrencia (cada leitura do site e uma chamada a JVM)."""
        key = (site.dex, site.class_desc, site.method_name, site.method_proto, value)
        entry = self._entries.get(key)
        if entry is None:
            entry = self._entries[key] = dict(make_entry(), count=0)
        entry["count"] += 1

    def entries(self, sort_key):
        return sorted(self._entries.values(), key=sort_key)
