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


# Cada linha da saida casa com no maximo UMA regra, testadas nesta ordem: (casa?, o que fazer com a linha).
# "Verifies" / "DOES NOT VERIFY" sao exatas: consulta direta em VERDICT.
VERDICT = {"Verifies": True, "DOES NOT VERIFY": False}


def _scheme(data, m):
    data["schemes"][m.group(1)] = {"name": m.group(2), "verified": m.group(3) == "true"}


def _verified_for(data, m):
    data["verified_for"][m.group(1)] = m.group(2) == "true"


def _signers(data, m):
    scheme, idx, key, value = m.groups()
    data["signers"].setdefault((scheme, int(idx or 1)), {})[key] = value


def _signer_count(data, ln):
    data["number_of_signers"] = int(ln.split(": ", 1)[1])


def _other(data, ln):
    k, v = ln.split(": ", 1)
    data["other"][k] = v


RULES = (
    (lambda ln: ln.startswith("ERROR"), lambda data, ln, m: data["errors"].append(ln)),
    (lambda ln: ln.startswith("WARNING"), lambda data, ln, m: data["warnings"].append(ln)),
    (SCHEME.match, lambda data, ln, m: _scheme(data, m)),
    (FOR.match, lambda data, ln, m: _verified_for(data, m)),
    (lambda ln: ln.startswith("Number of signers: "), lambda data, ln, m: _signer_count(data, ln)),
    (SIGNER.match, lambda data, ln, m: _signers(data, m)),
    (lambda ln: ": " in ln and not ln.startswith("-----"), lambda data, ln, m: _other(data, ln)),
)


def _read_line(data, ln):
    if ln in VERDICT:
        data["verifies"] = VERDICT[ln]
        return
    for matches, handle in RULES:
        m = matches(ln)
        if m:
            handle(data, ln, m)
            return


def _signer_list(signers):
    """{(esquema, n): campos} -> lista ordenada por numero do signatario e esquema."""
    ordered = sorted(signers.items(), key=lambda kv: (kv[0][1], kv[0][0] or ""))
    return [dict(index=i, **({"scheme": s.lower()} if s else {}), **v) for (s, i), v in ordered]


def parse(text):
    data = {"verifies": None, "schemes": {}, "verified_for": {}, "number_of_signers": None,
            "signers": {}, "errors": [], "warnings": [], "other": {}}
    for ln in text.splitlines():
        _read_line(data, ln.rstrip())
    data["signers"] = _signer_list(data["signers"])
    return data


def verify(tool, apk_path):
    pem = supports_pem(tool)
    args = ["verify", "-v", "--print-certs"] + (["--print-certs-pem"] if pem else [])
    res = process.run(tool, args + [apk_path], check=False)
    return Verify(parsed=parse(res.stdout + "\n" + res.stderr), exit_code=res.returncode,
                  certificates_pem=PEM.findall(res.stdout) if pem else None, raw_output=res.stdout, run=res)
