"""Element -> arvore JSON: {"tag", "attrs", "text"?, "children"?}, sem recursao (profundidade nao estoura a
pilha). Prefixos conhecidos viram android:/tools:; namespace desconhecido fica como {uri}nome."""

ANDROID_NS = "http://schemas.android.com/apk/res/android"
NAMESPACES = {ANDROID_NS: "android", "http://schemas.android.com/tools": "tools"}


def _name(qname, ns):
    if qname.startswith("{"):
        uri, local = qname[1:].split("}", 1)
        return f"{ns.get(uri, '{' + uri + '}')}:{local}"
    return qname


def _node(el, ns):
    node = {"tag": _name(el.tag, ns), "attrs": {_name(k, ns): v for k, v in el.attrib.items()}}
    if el.text and el.text.strip():
        node["text"] = el.text  # ex.: <domain>exemplo.com</domain> no network security config
    return node


def to_tree(root, ns=NAMESPACES):
    out = _node(root, ns)
    stack = [(root, out)]
    while stack:
        el, node = stack.pop()
        kids = [_node(c, ns) for c in el]
        if kids:
            node["children"] = kids
            stack.extend(zip(el, kids, strict=True))  # kids vem de el: mesmo tamanho
    return out


def attr(el, name, uri=ANDROID_NS):
    """Atributo com namespace (padrao android:), ou None se ausente ou se o elemento nao existe."""
    return el.get("{" + uri + "}" + name) if el is not None else None
