"""Fato `signature`: o que o apksigner diz sobre a assinatura (tools.android.apksigner) e, de cada
certificado que ele entrega em PEM, a descricao estruturada (tools.x509): titular, emissor, serie,
validade, algoritmos e fingerprints.

Codigo de saida != 0 do apksigner e o fato "nao verifica" (verifies=false), nao erro da extracao. Sem
resultado nenhum (nem "Verifies" nem "DOES NOT VERIFY") e erro. O texto bruto vai junto como evidencia.
Validade vencida ou chave fraca NAO sao julgadas aqui: so os valores; quem decide e o gate."""
from ..envelope import Extraction, tool_record
from ..tools import x509
from ..tools.android import apksigner, locate
from ..tools.android.locate import Tool

NAME = "signature"
LIMITS = ["certificates: so os certificados que o apksigner entrega em PEM (--print-certs-pem); "
          "build-tools sem essa opcao -> certificates=null",
          "datas em UTC; o fato nao compara validade com a data de hoje (decisao do gate)"]


def certificates(pems):
    """-> lista na ordem do apksigner, sem repetir o mesmo PEM; PEM ilegivel vira {"error": ...}."""
    out, seen = [], set()
    for pem in pems:
        key = "".join(pem.split())
        if key in seen:
            continue
        seen.add(key)
        try:
            out.append(x509.describe(pem))
        except ValueError as e:
            out.append({"error": f"certificado ilegivel: {e}"})
    return out


def build_data(v):
    """apksigner.Verify -> data do fato. Sem resultado nenhum do apksigner e erro (RuntimeError)."""
    if v.parsed["verifies"] is None:
        raise RuntimeError(f"apksigner sem resultado (codigo {v.exit_code}): {v.run.stderr.strip()[-300:]}")
    certs = certificates(v.certificates_pem) if v.certificates_pem is not None else None
    return dict(v.parsed, exit_code=v.exit_code, certificates=certs, certificates_pem=v.certificates_pem,
                raw_output=v.raw_output)


def extract(ctx):
    tool = locate.apksigner()
    v = apksigner.verify(tool, ctx.apk_path)
    data = build_data(v)
    tools = [tool_record(tool, v.run)]
    if data["certificates"] is not None:
        tools.append(tool_record(Tool("x509", [], x509.VERSION)))
    return Extraction(data, tools)
