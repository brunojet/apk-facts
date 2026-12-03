"""Parse seguro de XML vindo de ferramenta que decodificou um APK (o conteudo e controlado por quem fez o APK).

Regras, iguais em qualquer Python/expat:
- DTD (<!DOCTYPE) ou declaracao de entidade (<!ENTITY): recusado. As ferramentas nunca geram DTD; isso
  so aparece em lixo ou ataque (billion laughs, entidade externa). Nao depende da versao do expat.
- caractere proibido no XML 1.0 (ex.: \\x01), literal ou como referencia &#1;: trocado por U+FFFD e
  CONTADO no relatorio. Um caractere estranho nao derruba o fato inteiro, e a troca fica registrada.
- profundidade acima de MAX_DEPTH: recusado com erro claro.
Erro de parse vira XmlError (o fato sai com ok=false)."""
import re
import xml.etree.ElementTree as ET

MAX_DEPTH = 64  # manifests reais tem ~5 niveis; network config, menos de 10
REPLACEMENT = "�"

_DTD = re.compile(r"<!\s*(DOCTYPE|ENTITY)", re.IGNORECASE)
# fora de: \t \n \r, 0x20-0xD7FF, 0xE000-0xFFFD, 0x10000-0x10FFFF
_INVALID = re.compile("[^\t\n\r -퟿-�\U00010000-\U0010ffff]")
_CHAR_REF = re.compile(r"&#(x[0-9a-fA-F]+|[0-9]+);")


class XmlError(ValueError):
    pass


def _valid_code_point(cp):
    return cp in (0x9, 0xA, 0xD) or 0x20 <= cp <= 0xD7FF or 0xE000 <= cp <= 0xFFFD or 0x10000 <= cp <= 0x10FFFF


def _fix_ref(match, counter):
    ref = match.group(1)  # a regex garante digitos validos: int() nao falha
    cp = int(ref[1:], 16) if ref[0] == "x" else int(ref)
    if _valid_code_point(cp):
        return match.group(0)
    counter[0] += 1
    return REPLACEMENT


def parse(text, max_depth=MAX_DEPTH):
    """-> (raiz Element, {"invalid_chars_replaced": n})"""
    if _DTD.search(text):
        raise XmlError("XML com DTD/entidade (<!DOCTYPE ou <!ENTITY) recusado")
    counter = [0]
    text, n = _INVALID.subn(REPLACEMENT, text)
    counter[0] += n
    text = _CHAR_REF.sub(lambda m: _fix_ref(m, counter), text)
    try:
        # DTD/<!ENTITY ja recusados acima: sem DTD nao ha entidade a expandir (XXE, billion laughs; CWE-20/776)
        root = ET.fromstring(text)  # noqa: S314  # nosec B314
    except ET.ParseError as e:
        raise XmlError(f"XML invalido: {e}") from None
    stack = [(root, 1)]
    while stack:
        el, depth = stack.pop()
        if depth > max_depth:
            raise XmlError(f"XML com profundidade acima de {max_depth}")
        stack.extend((c, depth + 1) for c in el)
    return root, {"invalid_chars_replaced": counter[0]}
