"""Linha de comando do apk-facts.

  apk-facts doctor                                   ferramentas encontradas e versoes
  apk-facts run APK --out-dir DIR [--only ...] [--crosscheck]
  apk-facts <fato> APK [--out ARQ]                   um fato (saida padrao: stdout)
  apk-facts-<fato> APK [--out ARQ]                   idem, executavel dedicado

Codigos de saida (status mais grave entre os fatos): 0 = complete; 5 = partial (algum item sem leitura, ver
`issues`); 4 = error (algum fato falhou); 3 = refused, erro de uso ou entrada invalida: nenhuma ferramenta roda.
"""
import argparse
import contextlib
import json
import sys

from . import runner
from .envelope import EXIT_CODES, worst
from .preflight import PreflightError
from .tools.android import locate
from .tools.process.shutdown import exit_on_signals

FACT_HELP = {
    "files": "conteudo do APK (zipfile): nome, tamanhos, sha256, magic de cada entrada",
    "signature": "apksigner verify -v --print-certs: verificacao, esquemas, certificados",
    "manifest": "apkanalyzer manifest print: manifest completo em JSON + leituras diretas",
    "native_libs": "llvm-readelf/llvm-nm: cada ELF do APK (NEEDED, build-id, exports JNI, imports)",
    "calls": "dexlib2: chamadas diretas a APIs-alvo, com quem chama",
    "classes": "dexlib2: classes do APK com superclasse e interfaces",
    "byte_arrays": "dexlib2: arrays de bytes que, lidos como texto, contem URLs",
    "strings": "dexlib2: strings constantes iguais a nomes de classes-alvo (ex.: dalvik.system.DexClassLoader)",
    "constants": "dexlib2: campos static final com valor constante nas classes-alvo (ex.: BuildConfig de um SDK)",
    "crosscheck": "OPCIONAL: apkanalyzer dex packages x calls (precisa do calls.json)",
}


def _cmd(name):
    return name.replace("_", "-")


def _add_common(p):
    p.add_argument("--config", help="alvos observados no DEX (padrao: data/targets.json do pacote)")


def _emit(doc, out):
    text = json.dumps(doc, ensure_ascii=False, indent=1)
    if out:
        runner.write(doc, out)
    else:
        sys.stdout.write(text + "\n")


def _single(name, argv=None, prog=None):
    p = argparse.ArgumentParser(prog=prog or f"apk-facts {_cmd(name)}", description=FACT_HELP[name])
    p.add_argument("apk")
    p.add_argument("--out", help="arquivo JSON de saida (padrao: stdout)")
    _add_common(p)
    if name == "crosscheck":
        p.add_argument("--facts-dir", required=True, help="pasta com o calls.json do mesmo APK")
    a = p.parse_args(argv)
    try:
        docs = runner.run(a.apk, [name], a.config, getattr(a, "facts_dir", None), out_file=a.out)
    except PreflightError as e:
        _refused(e)
        with contextlib.suppress(OSError):  # --out sem escrita ja esta entre os problemas
            _emit(e.docs[name], a.out)
        return 3
    _emit(docs[name], a.out)
    return EXIT_CODES[docs[name]["status"]]


def _refused(err):
    print("entrada invalida, nenhuma ferramenta rodou:", file=sys.stderr)
    for problem in err.problems:
        print(f"  - {problem}", file=sys.stderr)


def _parser():
    p = argparse.ArgumentParser(prog="apk-facts", description="Extrai FATOS de um APK em JSON (sem decisao).",
                                formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog="fatos:\n" + "\n".join(f"  {_cmd(k):<12} {v}" for k, v in FACT_HELP.items()))
    sub = p.add_subparsers(dest="cmd", metavar="comando")
    sub.add_parser("doctor", help="mostra as ferramentas encontradas e as versoes")
    r = sub.add_parser("run", help="gera todos os fatos (crosscheck so com --crosscheck)")
    r.add_argument("apk")
    r.add_argument("--out-dir", required=True)
    r.add_argument("--only", nargs="+", choices=runner.DEFAULT, metavar="FATO")
    r.add_argument("--crosscheck", action="store_true", help="inclui a contraprova com o apkanalyzer")
    _add_common(r)
    for name in FACT_HELP:
        sub.add_parser(_cmd(name), help=FACT_HELP[name], add_help=False)
    return p


def _doctor():
    st = locate.doctor()
    for k, v in st.items():
        print(f"{'OK ' if v['ok'] else 'FALTA'} {k:<13} {v['info']}")
    return 0 if all(v["ok"] for v in st.values()) else 4


def _progress(name, doc):
    detail = ""
    if doc["error"]:
        detail = f"  {doc['error']}"
    elif doc["issues"]:
        detail = f"  {len(doc['issues'])} item(ns) sem leitura"
    print(f"{doc['status']:<8} {name:<12} {doc['seconds']}s{detail}", file=sys.stderr)


def _run(a):
    sections = list(a.only or runner.DEFAULT) + (["crosscheck"] if a.crosscheck else [])
    try:
        docs = runner.run(a.apk, sections, a.config, out_dir=a.out_dir, on_done=_progress)
    except PreflightError as e:
        _refused(e)
        return 3
    return EXIT_CODES[worst(d["status"] for d in docs.values())]


def main(argv=None):
    exit_on_signals()  # SIGTERM/SIGHUP passam pelo `with` e matam as ferramentas em execucao
    argv = list(sys.argv[1:] if argv is None else argv)
    p = _parser()
    if argv and argv[0] in {_cmd(n) for n in FACT_HELP}:
        return _single(argv[0].replace("-", "_"), argv[1:])
    a = p.parse_args(argv)
    if a.cmd == "doctor":
        return _doctor()
    if a.cmd == "run":
        return _run(a)
    p.print_help()
    return 3


def _entry(name):
    def f():
        exit_on_signals()
        sys.exit(_single(name, prog=f"apk-facts-{_cmd(name)}"))
    return f


files_main = _entry("files")
signature_main = _entry("signature")
manifest_main = _entry("manifest")
native_libs_main = _entry("native_libs")
calls_main = _entry("calls")
classes_main = _entry("classes")
byte_arrays_main = _entry("byte_arrays")
strings_main = _entry("strings")
constants_main = _entry("constants")
crosscheck_main = _entry("crosscheck")

if __name__ == "__main__":
    sys.exit(main())
