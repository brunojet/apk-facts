"""Ferramenta externa falsa para os testes: roda como processo de verdade (passa por tools.process),
mas responde com saidas prontas. Nada de SDK.

Uso nos testes:
    tool = fake_tool.make("apksigner", [{"when": "-h", "stdout": "--print-certs-pem"},
                                        {"stdout": "Verifies\\n", "code": 0}])
Cada regra: "when" (texto que deve aparecer nos argumentos; ausente = qualquer chamada), "stdout",
"stderr" e "code". Vale a PRIMEIRA regra que casar. Como script, imprime a resposta.
"""
import json
import os
import sys

from apk_facts.tools.android.locate import Tool

SPEC_VAR = "APK_FACTS_FAKE_TOOL_SPEC"


def make(name, rules):
    return Tool(name, [sys.executable, os.path.abspath(__file__)], f"{name} falso",
                env={SPEC_VAR: json.dumps(rules)})


def _answer(argv, rules):
    joined = " ".join(argv)
    for rule in rules:
        if rule.get("when", "") in joined:
            return rule
    return {"stderr": f"nenhuma regra para: {joined}", "code": 99}


if __name__ == "__main__":
    rule = _answer(sys.argv[1:], json.loads(os.environ[SPEC_VAR]))
    sys.stdout.write(rule.get("stdout", ""))
    sys.stderr.write(rule.get("stderr", ""))
    sys.exit(rule.get("code", 0))
