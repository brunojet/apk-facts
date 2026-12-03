"""Sinais de encerramento viram SystemExit, para o `with ChildProcess` rodar e matar a arvore.

Sem isso, SIGTERM (kill, docker stop, systemd) e SIGHUP (terminal fechado) matam o Python na hora, sem
`finally`: no Linux/macOS os filhos estao em sessao propria (nao recebem o sinal do terminal) e ficariam
orfaos rodando. SIGINT (Ctrl+C) ja vira KeyboardInterrupt. No Windows, SIGBREAK (Ctrl+Break) tambem entra.

So pode ser chamado na thread principal (regra do modulo signal): quem chama e o ponto de entrada (cli.py).
"""
import signal

SIGNALS = ("SIGTERM", "SIGHUP", "SIGBREAK")  # os que nao existem no sistema ficam de fora


def _exit(signum, frame):
    raise SystemExit(128 + signum)  # codigo de saida usual de "morto por sinal"


def exit_on_signals():
    """Instala o tratamento nos sinais que existem neste sistema. Devolve {sinal: tratamento anterior}."""
    previous = {}
    for name in SIGNALS:
        sig = getattr(signal, name, None)
        if sig is not None:
            previous[sig] = signal.signal(sig, _exit)
    return previous
