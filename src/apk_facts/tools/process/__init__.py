"""Execucao das ferramentas externas.

  execute.py   run(tool, args) -> Result: timeout, limite de saida, erro explicito (API para quem chama)
  child.py     ChildProcess: o processo filho e TODOS os descendentes; matar e esperar sem corrida
  _posix.py    Linux/macOS: sessao propria (grupo de processos), killpg, waitid/wait4 + rusage
  _windows.py  Windows: Job Object (mata a arvore), pico de memoria pelo working set
"""
from .child import ChildProcess
from .execute import Result, ToolError, default_max_output, default_timeout, run

__all__ = ["ChildProcess", "Result", "ToolError", "default_max_output", "default_timeout", "run"]
