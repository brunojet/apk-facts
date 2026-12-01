"""Fato `signature`: `apksigner verify -v --print-certs` (build-tools oficial).

A saida do apksigner e uma linha por fato no formato "chave: valor". O Python so separa chave e
valor; o texto bruto vai junto como evidencia. Codigo de saida != 0 do apksigner e o fato
"nao verifica" (verifies=false), nao erro da extracao. Se a versao suportar --print-certs-pem,
os certificados PEM tambem sao guardados."""
import re

from .. import proc, toolchain
from ..common import tool_record

NAME = "signature"
LIMITS = []

SCHEME = re.compile(r"^Verified using (v[\d.]+) scheme \(([^)]*)\): (true|false)$")
FOR = re.compile(r"^Verified for (\w+): (true|false)$")
SIGNER = re.compile(r"^Signer #(\d+) (.+?): (.*)$")
PEM = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)


def _supports_pem(tool):
    res = proc.run(tool, ["verify", "-h"], check=False)
    return "--print-certs-pem" in (res.stdout + res.stderr)


def parse(text):
    lines = [ln.rstrip() for ln in text.splitlines()]
    data = {"verifies": None, "schemes": {}, "verified_for": {}, "number_of_signers": None,
            "signers": {}, "errors": [], "warnings": [], "other": {}}
    for ln in lines:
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
            data["signers"].setdefault(m.group(1), {})[m.group(2)] = m.group(3)
        elif ": " in ln and not ln.startswith("-----"):
            k, v = ln.split(": ", 1)
            data["other"][k] = v
    data["signers"] = [dict(index=int(k), **v) for k, v in sorted(data["signers"].items(), key=lambda kv: int(kv[0]))]
    return data


def extract(ctx):
    tool = toolchain.apksigner()
    args = ["verify", "-v", "--print-certs"]
    pem = _supports_pem(tool)
    if pem:
        args.append("--print-certs-pem")
    res = proc.run(tool, args + [ctx.apk_path], check=False)
    data = parse(res.stdout + "\n" + res.stderr)
    if data["verifies"] is None:
        raise RuntimeError(f"apksigner sem resultado (codigo {res.returncode}): {res.stderr.strip()[-300:]}")
    data["exit_code"] = res.returncode
    data["certificates_pem"] = PEM.findall(res.stdout) if pem else None
    data["raw_output"] = res.stdout
    return data, [tool_record(tool, res)]
