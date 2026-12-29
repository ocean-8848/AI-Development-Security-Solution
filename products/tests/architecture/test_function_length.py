"""A person who is new here can read a function: it fits on one or two screens. Counted from `def` to its last line, with everything inside, also other functions."""
import ast
from pathlib import Path

PRODUCTS = Path(__file__).resolve().parents[2]
LIMIT = 80


def too_long(text: str, where: str) -> list[str]:
    """One line for each function of this source that is longer than LIMIT. A function inside another one is measured too."""
    lengths = [(n.name, n.lineno, n.end_lineno - n.lineno + 1) for n in ast.walk(ast.parse(text)) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    return [f"{where}:{line} {name}() has {length} lines, the limit is {LIMIT}. Move its steps into functions of their own, each with a name that says what it decides"
            for name, line, length in sorted(lengths, key=lambda x: x[1]) if length > LIMIT]


def test_no_function_is_too_long():
    files = sorted(f for d in ("packages", "frameworks") for f in PRODUCTS.glob(f"{d}/*/src/**/*.py"))
    assert files
    found = [x for f in files for x in too_long(f.read_text(encoding="utf-8"), str(f.relative_to(PRODUCTS)))]
    assert not found, "\n" + "\n".join(found)


def test_a_function_that_is_too_long_is_found():
    """One line more than the limit counts, one that just fits does not. A long function inside a class or another function is found with its own name."""
    body = lambda indent, lines: "".join(f"{indent}x = {i}\n" for i in range(lines))
    assert not too_long(f"def fits():\n{body('    ', LIMIT - 1)}", "a.py")
    assert too_long(f"\ndef long():\n{body('    ', LIMIT)}", "a.py")[0].startswith(f"a.py:2 long() has {LIMIT + 1} lines")
    inside = too_long(f"class A:\n    async def outer(self):\n        def inner():\n{body(' ' * 12, LIMIT)}", "a.py")
    assert [x.split(" has ")[0] for x in inside] == ["a.py:2 outer()", "a.py:3 inner()"]
