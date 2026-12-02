"""Processo filho falso para testar tools/dexlib2/client.py: segue o contrato (--apk --config --classpath
--xmx --out) e grava no --out os argumentos que recebeu."""
import argparse
import json
import sys

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    for opt in ("--apk", "--config", "--classpath", "--xmx", "--out"):
        ap.add_argument(opt, required=True)
    a = ap.parse_args()
    if a.apk == "falha.apk":
        sys.exit("filho falhou")
    with open(a.config, encoding="utf-8") as f:
        config_bytes = f.read()
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(dict(vars(a), config_bytes=config_bytes), f)
