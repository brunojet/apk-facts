"""XML de ferramentas (ex.: apkanalyzer) -> arvore JSON, com regras de seguranca num lugar so.

  safe.py   parse(texto): recusa DTD/entidades, troca (e conta) caracteres invalidos, limita profundidade
  tree.py   to_tree(elemento): conversao sem recursao, com tag, atributos (prefixos android:/tools:) e texto

Todo fato que le XML usa este pacote; nenhum faz parse ou "sanitizacao" por conta propria.
"""
from .safe import MAX_DEPTH, XmlError, parse
from .tree import ANDROID_NS, NAMESPACES, attr, to_tree

__all__ = ["ANDROID_NS", "MAX_DEPTH", "NAMESPACES", "XmlError", "attr", "parse", "to_tree"]
