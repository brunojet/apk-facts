"""Linha de comando do apk-facts.

  apk-facts doctor                                   ferramentas encontradas e versoes
  apk-facts run APK --out-dir DIR [--only ...] [--crosscheck]
  apk-facts <fato> APK [--out ARQ]                   um fato (saida padrao: stdout)
  apk-facts-<fato> APK [--out ARQ]                   idem, executavel dedicado

Codigos de saida: 0 = fatos gerados sem erro; 4 = algum fato saiu com erro (ok=false); 3 = erro de uso.
"""
import argparse
import json
import sys

from . import runner, toolchain

FACT_HELP = {
    "files": "conteudo do APK (zipfile): nome, tamanhos, sha256, magic de cada entrada",
    "signature": "apksigner verify -v --print-certs: verificacao, esquemas, certificados",
    "manifest": "apkanalyzer manifest print: manifest completo em JSON + leituras diretas",
    "native_libs": "llvm-readelf/llvm-nm: cada ELF do APK (NEEDED, build-id, exports JNI, imports)",
    "calls": "dexlib2: chamadas diretas a APIs-alvo, com quem chama",
    "classes": "dexlib2: classes do APK com superclasse e interfaces",
    "byte_arrays": "dexlib2: arrays de bytes que, lidos como texto, contem URLs",
    "strings": "dexlib2: strings constantes iguais a nomes de classes-alvo (ex.: dalvik.system.DexClassLoader)",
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
    docs = runner.run(a.apk, [name], a.config, getattr(a, "facts_dir", None))
    _emit(docs[name], a.out)
    return 0 if docs[name]["ok"] else 4


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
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
    if argv and argv[0] in {_cmd(n) for n in FACT_HELP}:
        name = argv[0].replace("-", "_")
        return _single(name, argv[1:])
    a = p.parse_args(argv)
    if a.cmd == "doctor":
        st = toolchain.doctor()
        for k, v in st.items():
            print(f"{'OK ' if v['ok'] else 'FALTA'} {k:<13} {v['info']}")
        return 0 if all(v["ok"] for v in st.values()) else 4
    if a.cmd == "run":
        sections = list(a.only or runner.DEFAULT) + (["crosscheck"] if a.crosscheck else [])
        docs = runner.run(a.apk, sections, a.config, out_dir=a.out_dir,
                          on_done=lambda n, d: print(f"{'ok  ' if d['ok'] else 'ERRO'} {n:<12} {d['seconds']}s"
                                                     + ("" if d["ok"] else f"  {d['error']}"), file=sys.stderr))
        return 0 if all(d["ok"] for d in docs.values()) else 4
    p.print_help()
    return 3


def _entry(name):
    def f():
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
crosscheck_main = _entry("crosscheck")

if __name__ == "__main__":
    sys.exit(main())
