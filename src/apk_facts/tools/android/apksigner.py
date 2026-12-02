"""apksigner (build-tools): `verify -v --print-certs` (+ `--print-certs-pem` se a versao suportar).

A saida e uma linha por informacao no formato "chave: valor"; aqui so separamos chave e valor."""
import re
from dataclasses import dataclass

from .. import process

SCHEME = re.compile(r"^Verified using (v[\d.]+) scheme \(([^)]*)\): (true|false)$")
FOR = re.compile(r"^Verified for (\w+): (true|false)$")
# "Signer #1 certificate DN: ..." (apksigner ate 35) ou "V3.0 Signer: certificate DN: ..." (36+, com o esquema)
SIGNER = re.compile(r"^(?:(V[\d.]+) )?Signer(?: #(\d+))?:? (.+?): (.*)$")
PEM = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)


@dataclass
class Verify:
    parsed: dict             # parse() da saida
    exit_code: int           # != 0 tambem quando o APK "nao verifica"
    certificates_pem: object  # lista de PEM, ou None se a versao nao suporta --print-certs-pem
    raw_output: str
    run: object              # process.Result da execucao do verify


def supports_pem(tool):
    res = process.run(tool, ["verify", "-h"], check=False)
    return "--print-certs-pem" in (res.stdout + res.stderr)


def parse(text):
    data = {"verifies": None, "schemes": {}, "verified_for": {}, "number_of_signers": None,
            "signers": {}, "errors": [], "warnings": [], "other": {}}
    for ln in (ln.rstrip() for ln in text.splitlines()):
        if ln == "Verifies":
            data["verifies"] = True
        elif ln == "DOES NOT VERIFY":
            data["verifies"] = False
        elif ln.startswith("ERROR"):
            data["errors"].append(ln)
        elif ln.startswith("WARNING"):
            data["warnings"].append(ln)
        elif m := SCHEME.match(ln):
            data["schemes"][m.group(1)] = {"name": m.group(2), "verified": m.group(3) == "true"}
        elif m := FOR.match(ln):
            data["verified_for"][m.group(1)] = m.group(2) == "true"
        elif ln.startswith("Number of signers: "):
            data["number_of_signers"] = int(ln.split(": ", 1)[1])
        elif m := SIGNER.match(ln):
            scheme, idx, key, value = m.groups()
            data["signers"].setdefault((scheme, int(idx or 1)), {})[key] = value
        elif ": " in ln and not ln.startswith("-----"):
            k, v = ln.split(": ", 1)
            data["other"][k] = v
    data["signers"] = [dict(index=i, **({"scheme": s.lower()} if s else {}), **v)
                       for (s, i), v in sorted(data["signers"].items(), key=lambda kv: (kv[0][1], kv[0][0] or ""))]
    return data


def verify(tool, apk_path):
    pem = supports_pem(tool)
    args = ["verify", "-v", "--print-certs"] + (["--print-certs-pem"] if pem else [])
    res = process.run(tool, args + [apk_path], check=False)
    return Verify(parsed=parse(res.stdout + "\n" + res.stderr), exit_code=res.returncode,
                  certificates_pem=PEM.findall(res.stdout) if pem else None, raw_output=res.stdout, run=res)
