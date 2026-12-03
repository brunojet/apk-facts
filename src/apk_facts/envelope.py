"""Envelope comum de todo JSON de fatos, o registro das ferramentas usadas e o status. Sem regra de negocio.

Status de um fato (do melhor ao pior):
  complete  rodou inteiro; count=0 quer dizer "nao existe" (ex.: APK sem .so)
  partial   rodou, mas algum item ficou sem leitura: cada um esta em `issues`
  error     o fato falhou (data=null); o motivo esta em error/error_detail
  refused   entrada invalida (preflight): nenhuma ferramenta rodou
"""
import os
import time
from dataclasses import dataclass, field

from . import __version__

SCHEMA = "apk-facts/4"
STATUSES = ("complete", "partial", "error", "refused")
EXIT_CODES = {"complete": 0, "partial": 5, "error": 4, "refused": 3}
GENERATOR = {"name": "apk-facts", "version": __version__}  # quem gerou o JSON


@dataclass
class Extraction:
    """O que um fato devolve: data, registros das ferramentas e os itens que ficaram sem leitura.
    Cada issue e um dict com pelo menos "item" (o que nao foi lido) e "reason" (por que)."""
    data: object
    tools: list = field(default_factory=list)
    issues: list = field(default_factory=list)


def worst(statuses):
    """Status mais grave da lista (lista vazia = complete)."""
    return max(statuses, key=STATUSES.index, default="complete")


def tool_record(tool, result=None):
    """Registro de uma execucao de ferramenta: nome, versao, tempo e pico de memoria."""
    rec = {"name": tool.name, "version": tool.version}
    if result is not None:
        rec["seconds"] = result.seconds
        rec["peak_rss_mb"] = result.peak_rss_mb
    return rec


def tool_record_runs(tool, results):
    """Registro de varias execucoes da mesma ferramenta: quantas, tempo somado e maior pico."""
    rec = tool_record(tool)
    rec["runs"] = len(results)
    rec["seconds"] = round(sum(r.seconds for r in results), 2)
    peaks = [r.peak_rss_mb for r in results if r.peak_rss_mb is not None]
    rec["peak_rss_mb"] = max(peaks) if peaks else None
    return rec


def error_detail(exc, stage="extract"):
    """Erro estruturado para o relatorio. Falha de ferramenta (ToolError) traz motivo, codigo de saida e o
    fim de stdout/stderr; qualquer outra excecao traz tipo e mensagem."""
    detail = exc.detail() if hasattr(exc, "detail") else {"type": type(exc).__name__, "message": str(exc)}
    return dict(detail, stage=stage)


def fact_status(error, detail, issues):
    if error is not None:
        return "refused" if (detail or {}).get("stage") == "preflight" else "error"
    return "partial" if issues else "complete"


def envelope(section, apk_path, apk_sha256, data, started, error=None, tools=None, limits=None, detail=None,
             issues=None):
    """O consumidor confere schema, secao e sha256 do APK antes de usar os dados.
    `limits` descreve o que o fato NAO cobre (ex.: so chamadas diretas); `issues`, o que ficou sem leitura
    nesta execucao. `ok` = data utilizavel (complete ou partial); `status` diz se esta completo.
    `error` e uma linha (compatibilidade); `error_detail` e o mesmo erro estruturado (error_detail())."""
    return {
        "schema": SCHEMA,
        "generator": GENERATOR,
        "section": section,
        "apk": {"file": os.path.basename(apk_path), "sha256": apk_sha256},
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "seconds": round(time.time() - started, 2),
        "tools": tools or [],
        "limits": limits or [],
        "status": fact_status(error, detail, issues),
        "ok": error is None,
        "issues": (issues or []) if error is None else [],
        "error": error,
        "error_detail": detail if error is not None else None,
        "data": data if error is None else None,
    }
