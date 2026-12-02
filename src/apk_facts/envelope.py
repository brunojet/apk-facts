"""Envelope comum de todo JSON de fatos e o registro das ferramentas usadas. Sem regra de negocio."""
import os
import time

SCHEMA = "apk-facts/3"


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


def envelope(section, apk_path, apk_sha256, data, started, error=None, tools=None, limits=None, detail=None):
    """O consumidor confere schema, secao e sha256 do APK antes de usar os dados.
    `limits` descreve o que o fato NAO cobre (ex.: so chamadas diretas).
    `error` e uma linha (compatibilidade); `error_detail` e o mesmo erro estruturado (error_detail())."""
    return {
        "schema": SCHEMA,
        "section": section,
        "apk": {"file": os.path.basename(apk_path), "sha256": apk_sha256},
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "seconds": round(time.time() - started, 2),
        "tools": tools or [],
        "limits": limits or [],
        "ok": error is None,
        "error": error,
        "error_detail": detail if error is not None else None,
        "data": data if error is None else None,
    }
