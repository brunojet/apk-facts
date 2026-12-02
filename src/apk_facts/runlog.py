"""run.json: o status GLOBAL de uma execucao com pasta de saida.

Gravado no inicio com status "running" e reescrito a cada fato e no fim. Se o processo morrer no meio,
o arquivo fica em "running": quem consome sabe que a execucao esta incompleta, sem adivinhar pelos JSON
que sobraram. Status final = o mais grave entre os fatos (complete < partial < error < refused)."""
import os
import time

from .envelope import EXIT_CODES, SCHEMA, worst
from .output import write

NAME = "run.json"


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _fact_summary(doc):
    data = doc["data"]
    return {"status": doc["status"], "file": doc["section"] + ".json", "seconds": doc["seconds"],
            "count": data.get("count") if isinstance(data, dict) else None, "issues": len(doc["issues"]),
            "error": doc["error"]}


class RunLog:
    def __init__(self, out_dir, apk_path, apk_sha256, config_sha256, sections):
        self.path = os.path.join(out_dir, NAME) if out_dir else None
        self._started = time.time()
        self.doc = {"schema": SCHEMA, "kind": "run", "status": "running", "exit_code": None,
                    "apk": {"file": os.path.basename(apk_path), "sha256": apk_sha256},
                    "config_sha256": config_sha256, "sections": list(sections),
                    "started_at": _now(), "finished_at": None, "seconds": None, "facts": {}, "problems": []}
        self._save()

    def add(self, doc):
        self.doc["facts"][doc["section"]] = _fact_summary(doc)
        self._save()

    def finish(self, status=None, problems=()):
        """Status final: o informado (ex.: refused) ou o mais grave entre os fatos."""
        status = status or worst(f["status"] for f in self.doc["facts"].values())
        self.doc.update(status=status, exit_code=EXIT_CODES[status], finished_at=_now(),
                        seconds=round(time.time() - self._started, 2), problems=list(problems))
        self._save()
        return status

    def _save(self):
        if self.path:
            write(self.doc, self.path)
