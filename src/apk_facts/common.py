"""Envelope comum de todo JSON de fatos. Sem regra de negocio."""
import hashlib
import os
import time

SCHEMA = "apk-facts/3"


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def tool_record(tool, result=None):
    """Registro de uma execucao de ferramenta: nome, versao, tempo e pico de memoria."""
    rec = {"name": tool.name, "version": tool.version}
    if result is not None:
        rec["seconds"] = result.seconds
        rec["peak_rss_mb"] = result.peak_rss_mb
    return rec


def envelope(section, apk_path, apk_sha256, data, started, error=None, tools=None, limits=None):
    """O consumidor confere schema, secao e sha256 do APK antes de usar os dados.
    `limits` descreve o que o fato NAO cobre (ex.: so chamadas diretas)."""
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
        "data": data if error is None else None,
    }
