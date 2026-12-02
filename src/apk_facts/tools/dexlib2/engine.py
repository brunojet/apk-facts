"""Motor da passada pelo DEX: percorre as tabelas e as instrucoes e entrega cada parte aos detectores.

O motor nao sabe o que e alvo, chamada ou constante. Quem procura algo implementa `Detector` (as regras
ficam fora de tools, ex.: apk_facts/facts/dex/detectors/). O motor chama os detectores nesta ordem:

  1. on_class(dex, cls, desc)    cada classe de TODAS as DEX (tabela de classes), antes de qualquer loop
  2. index(dex, dexfile) -> bool  uma vez por DEX: o detector consulta as tabelas (metodos, strings...)
                                  e diz se precisa do loop de instrucoes nesta DEX
  3. opcodes                      instrucoes que o detector quer receber no loop
     on_instruction(site, ins)    so as instrucoes com opcode em `opcodes`, dos detectores que pediram
  4. dex_stats(dex) -> dict       numeros do detector sobre a DEX (entram em `stats`)
  5. result() -> dict             {chave do JSON: valor}
     issues() -> list             itens que o detector nao conseguiu ler (vazio = leu tudo)

O loop de instrucoes acontece UMA vez por DEX para todos os detectores, e so se algum pediu (passo 2).
"""


class Detector:
    """Interface. Os metodos padrao nao fazem nada: cada detector sobrescreve so o que usa."""
    opcodes = frozenset()

    def on_class(self, dex, cls, desc):
        pass

    def index(self, dex, dexfile):
        return False

    def on_instruction(self, site, ins):
        pass

    def dex_stats(self, dex):
        return {}

    def result(self):
        return {}

    def issues(self):
        return []


def js(obj):
    """Texto Java -> texto Python. Strings do DEX podem ter surrogates soltos (comum em ofuscacao), que nao
    existem em UTF-8 valido: nesse caso o Java codifica o caractere invalido como '?' (contado em
    `lossy_text()`)."""
    try:
        return str(obj)
    except UnicodeDecodeError:
        _LOSSY[0] += 1
        return bytes(obj.toString().getBytes("UTF-8")).decode("utf-8", "replace")


_LOSSY = [0]


def lossy_text():
    return _LOSSY[0]


def array_bytes(ins, limit):
    """Instrucao ARRAY_PAYLOAD -> bytes dos elementos (cada um & 0xFF), ou None se tiver mais de `limit`
    elementos: o tamanho e consultado antes, e nada acima do limite atravessa a ponte JVM -> Python."""
    elems = ins.getArrayElements()
    if elems.size() > limit:
        return None
    return bytes(int(x) & 0xFF for x in elems)


def proto(method):
    return "(" + "".join(js(p) for p in method.getParameterTypes()) + ")" + js(method.getReturnType())


class Site:
    """Onde uma instrucao esta: DEX, classe e metodo. Nome e prototipo so sao lidos se alguem pedir
    (cada leitura e uma chamada a JVM)."""
    __slots__ = ("dex", "class_desc", "method", "_name", "_proto")

    def __init__(self, dex, class_desc, method):
        self.dex, self.class_desc, self.method = dex, class_desc, method
        self._name = self._proto = None

    @property
    def method_name(self):
        if self._name is None:
            self._name = js(self.method.getName())
        return self._name

    @property
    def method_proto(self):
        if self._proto is None:
            self._proto = proto(self.method)
        return self._proto


def walk(dexes, detectors):
    """dexes: [(nome, DexFile)]. Devolve as estatisticas por DEX; os achados ficam nos detectores."""
    _announce_classes(dexes, detectors)
    stats = []
    for name, dexfile in dexes:
        by_op = _dispatch_table(name, dexfile, detectors)
        n_methods, n_ins = _scan_instructions(name, dexfile, by_op) if by_op else (0, 0)
        st = {"dex": name, "methods_with_code": n_methods, "instructions": n_ins}
        for det in detectors:
            st.update(det.dex_stats(name))
        stats.append(st)
    return stats


def _announce_classes(dexes, detectors):
    """Passo 1: cada classe de TODAS as DEX vai a todos os detectores, antes de qualquer loop."""
    for name, dexfile in dexes:
        for cls in dexfile.getClasses():
            _announce(name, cls, js(cls.getType()), detectors)


def _announce(name, cls, desc, detectors):
    for det in detectors:
        det.on_class(name, cls, desc)


def _dispatch_table(name, dexfile, detectors):
    """Passos 2 e 3: {opcode: [detectores]} so dos detectores que pediram o loop desta DEX (index -> True).
    Vazio = nenhum loop de instrucoes nesta DEX."""
    by_op = {}
    for det in detectors:
        if det.index(name, dexfile):
            for op in det.opcodes:
                by_op.setdefault(op, []).append(det)
    return by_op


def _scan_instructions(name, dexfile, by_op):
    """Loop unico de instrucoes da DEX: custo por instrucao = uma consulta ao dicionario `by_op`.
    -> (metodos com codigo, instrucoes)."""
    n_methods = n_ins = 0
    for cls in dexfile.getClasses():
        desc = js(cls.getType())
        for method in cls.getMethods():
            impl = method.getImplementation()
            if impl is None:
                continue
            n_methods += 1
            n_ins += _scan_method(Site(name, desc, method), impl, by_op)
    return n_methods, n_ins


def _scan_method(site, impl, by_op):
    n = 0
    for ins in impl.getInstructions():
        n += 1
        for det in by_op.get(ins.getOpcode(), ()):
            det.on_instruction(site, ins)
    return n
