"""Trava de complexidade do codigo de src/apk_facts (so biblioteca padrao: ast).

Cada funcao precisa ficar dentro dos limites abaixo. Passou do limite = quebrar em funcoes com nome.
  complexidade ciclomatica <= MAX_COMPLEXITY  (1 + cada if/elif, for, while, except, expressao if,
                                               for/if de compreensao, e cada and/or a mais)
  blocos aninhados         <= MAX_BLOCKS      (for/while/if/with/try um dentro do outro; elif nao conta)
  loops aninhados          <= MAX_LOOPS       (for/while e for de compreensao)
"""
import ast
import os
import unittest

import apk_facts

MAX_COMPLEXITY = 10
MAX_BLOCKS = 3
MAX_LOOPS = 2

FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)
BLOCKS = (ast.For, ast.AsyncFor, ast.While, ast.If, ast.With, ast.AsyncWith, ast.Try)
LOOPS = (ast.For, ast.AsyncFor, ast.While, ast.comprehension)
BRANCHES = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp)


def _own_nodes(fn):
    """Nos da funcao, sem entrar em funcoes/classes definidas dentro dela (elas sao medidas a parte)."""
    stack = list(ast.iter_child_nodes(fn))
    while stack:
        node = stack.pop()
        if isinstance(node, FUNCS + (ast.ClassDef,)):
            continue
        yield node
        stack.extend(ast.iter_child_nodes(node))


def complexity(fn):
    total = 1
    for node in _own_nodes(fn):
        if isinstance(node, BRANCHES):
            total += 1
        elif isinstance(node, ast.comprehension):
            total += 1 + len(node.ifs)
        elif isinstance(node, ast.BoolOp):
            total += len(node.values) - 1
    return total


def _is_elif(node, parent):
    return isinstance(node, ast.If) and isinstance(parent, ast.If) and parent.orelse == [node]


def depth(node, kinds, level=0):
    best = level
    for child in ast.iter_child_nodes(node):
        if isinstance(child, FUNCS + (ast.ClassDef, ast.Lambda)):
            continue
        counts = isinstance(child, kinds) and not _is_elif(child, node)
        best = max(best, depth(child, kinds, level + 1 if counts else level))
    return best


def functions(root):
    for folder, _, files in os.walk(root):
        for name in sorted(files):
            if name.endswith(".py"):
                path = os.path.join(folder, name)
                with open(path, encoding="utf-8") as f:
                    tree = ast.parse(f.read(), path)
                for fn in ast.walk(tree):
                    if isinstance(fn, FUNCS):
                        yield f"{os.path.relpath(path, root)}:{fn.lineno} {fn.name}", fn


class TestComplexity(unittest.TestCase):
    def test_limits(self):
        root = os.path.dirname(apk_facts.__file__)
        over = []
        for where, fn in functions(root):
            cc, blocks, loops = complexity(fn), depth(fn, BLOCKS), depth(fn, LOOPS)
            if cc > MAX_COMPLEXITY or blocks > MAX_BLOCKS or loops > MAX_LOOPS:
                over.append(f"{where}: complexidade {cc}, blocos {blocks}, loops {loops}")
        self.assertEqual(over, [], "funcoes acima do limite (quebre em funcoes com nome):\n" + "\n".join(over))

    def test_measures(self):
        fn = ast.parse(
            "def f(x):\n"
            "    for a in x:\n"
            "        if a and b or c:\n"
            "            pass\n"
            "        elif a:\n"
            "            pass\n"
            "    return [y for y in x if y]\n").body[0]
        self.assertEqual(complexity(fn), 1 + 1 + 1 + 2 + 1 + 2)  # for, if, and/or, elif, compreensao+if
        self.assertEqual((depth(fn, BLOCKS), depth(fn, LOOPS)), (2, 1))  # elif nao aprofunda
