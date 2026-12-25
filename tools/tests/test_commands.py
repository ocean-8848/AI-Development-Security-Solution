"""The commands that people read are the commands that the code has. This uses the parser that `adss` really starts; handbook/tools/check.mjs only reads the source text.

1. P00 and the code name the same commands.
2. Every `adss …` example in the handbook, the other Markdown pages, the YAML files, the hooks and the messages of the code can be parsed. Nothing is run.

How to write an example, so that this test can read it:
  <…>      a value that the reader fills in. "$VAR" is the same
  a|b      one of several values. Each of them is tried
  [ … ]    an optional part. The example is tried with it and without it
  …        at the end: arguments are left out on purpose. The subcommand and the options that are written must still exist
A name without arguments (`adss mr-audit`, `adss secrets`) is the name of a tool, not an example. In YAML files it is not accepted: there a person looks for the next step."""
import argparse
import ast
import html
import io
import itertools
import json
import re
import shlex
import subprocess
import tokenize
from pathlib import Path

import pytest

from adss import cli

ROOT = Path(__file__).resolve().parents[2]
P00 = ROOT / "handbook/products/P00-overview.md"
VALUE = "1"  # stands for <…>, and is a valid text, path and number


class Stop(Exception):
    pass


@pytest.fixture(scope="module")
def parser():
    """The real parser. It raises instead of ending the process, and accepts VALUE where only some words are allowed."""
    seen, check = [], argparse.ArgumentParser._check_value

    def grab(self, *_, **__):
        seen.append(self)
        raise Stop

    def error(self, message):
        raise ValueError(f"{self.prog}: {message}")

    def value(self, action, v):
        if isinstance(action, argparse._SubParsersAction) or str(v) != VALUE:
            check(self, action, v)

    with pytest.MonkeyPatch.context() as m:
        m.setattr(argparse.ArgumentParser, "parse_args", grab)
        with pytest.raises(Stop):
            cli.main()
    with pytest.MonkeyPatch.context() as m:
        m.setattr(argparse.ArgumentParser, "error", error)
        m.setattr(argparse.ArgumentParser, "_check_value", value)
        yield seen[0]


def _subs(p) -> dict:
    return next((a.choices for a in p._actions if isinstance(a, argparse._SubParsersAction)), {})


def test_p00_names_every_command_and_no_other(parser):
    real = set(_subs(parser))
    text = P00.read_text(encoding="utf-8")
    cells = re.findall(r"^\| K\d\d \| .*\| ([^|]+) \|$", text, re.M)
    shared = re.search(r"^### [\d.]+ 公共入口\n(.*?)(?=^##)", text, re.M | re.S)[1]
    cells += re.findall(r"^\| (`[a-z-]+`) \| [^|]+ \|$", shared, re.M)
    assert real == {c for cell in cells for c in re.findall(r"`([a-z-]+)`", cell)}


# ---------- read one example ----------

def problem(parser, text: str, names: bool = True) -> str:
    """Why the example cannot be run, or "". `text` starts after `adss `."""
    text = re.sub(r"<[^<>]*>|\$\$?\{[^}]*\}|\$\$?\w+", VALUE, text)
    text = re.sub(r"(^|\s)#.*", "", text)
    if re.search(r"\[[^\[\]]*\]", text):
        short = re.sub(r"\[[^\[\]]*\]", " ", text)
        return problem(parser, short, names) or problem(parser, re.sub(r"[\[\]]", " ", text), names)
    try:
        lex = shlex.shlex(re.sub(r"(?<=[\w.-])\|(?=[\w.-])", "\x01", text), posix=True, punctuation_chars="|&;>")
        lex.whitespace_split, lex.commenters = True, ""
        words = list(itertools.takewhile(lambda w: not re.fullmatch(r"[|&;>]+", w), lex))
    except ValueError as e:
        return f"引号不成对：{e}"
    if "--" in words:  # cli.main() cuts the command of another program off here
        words = words[:words.index("--")]
    left_out = bool(words) and words[-1] in ("…", "...")
    if left_out:
        words.pop()
    p, path = parser, []
    while words[len(path):] and words[len(path)] in _subs(p):
        path.append(words[len(path)])
        p = _subs(p)[path[-1]]
    rest = words[len(path):]
    if left_out or names and not rest and (len(path) == 1 or _subs(p)):
        if not path or rest and _subs(p):
            return f"没有这个子命令：{' '.join(words)}"
        known = {o for a in p._actions for o in a.option_strings}
        return "".join(f"没有这个参数：{w} " for w in rest if w.startswith("--") and w.split("=")[0] not in known)
    for one in itertools.product(*(w.split("\x01") for w in words)):
        try:
            parser.parse_args(list(one))
        except ValueError as e:
            return str(e)
        except SystemExit:  # --help
            pass
    return ""


# ---------- find the examples ----------

RUN = re.compile(r"(?:^|(?<=[\s;&|(]))(?:uv run (?:--[\w-]+(?: tools)? )*)?adss ")


def in_markdown(text: str):
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    fence = re.compile(r"^([ >]*)(`{3,}|~{3,})[^\n]*\n(.*?)^[ >]*\2[ \t]*$", re.M | re.S)
    for m in fence.finditer(text):
        for line in re.sub(r"\s*\\\n\s*", " ", m[3]).split("\n"):
            code, _, note = re.sub(r"(^|\s)#", "\0", line, count=1).partition("\0")
            yield from (code[c.end():] for c in RUN.finditer(code))
            yield from in_sentence(note)
    for m in re.finditer(r"(`+)(.+?)\1", fence.sub("", text)):
        span = m[2].replace("\\|", "|")  # in a table
        yield from (span[c.end():] for c in RUN.finditer(span))


# In a sentence the example ends where the Chinese text goes on
SENTENCE = re.compile(r"(?<![\w./-])adss ((?:<[^<>\n]*>|[\x20-\x3b\x3d\x3f-\x5f\x61-\x7e…])+)")


def in_sentence(text: str):
    for m in SENTENCE.finditer(html.unescape(text)):
        e = m[1].strip()
        while e and (e[-1] in ".,;:" or e[-1] in ")]}" and e.count(e[-1]) > e.count("([{"[")]}".index(e[-1])]) or e[-1] in "'\"`" and e.count(e[-1]) % 2):
            e = e[:-1].rstrip()
        if re.match(r"[a-z]", e):
            yield e


def in_dockerfile(text: str):
    """CMD and ENTRYPOINT as a list of words. Together they are one command. Other lines, and a command inside a shell word, are read as text."""
    note, start = re.compile(r"^\s*#.*\n?", re.M), {}
    for m in note.finditer(text):
        yield from in_sentence(m[0])
    for line in re.sub(r"\\\n\s*", " ", note.sub("", text)).split("\n"):
        if re.match(r"\s*FROM\s", line, re.I):  # a new stage starts without a command
            yield from in_words(start)
            start = {}
        m = re.match(r"\s*(CMD|ENTRYPOINT)\s+(\[.*\])\s*$", line, re.I)
        if m:
            start[m[1].upper()] = json.loads(m[2])
        else:
            yield from in_sentence(line)
    yield from in_words(start)


def in_words(start: dict):
    words = start.get("ENTRYPOINT", []) + start.get("CMD", [])
    if words and Path(words[0]).name == "adss":
        yield shlex.join(words[1:])
    else:
        for w in words:
            yield from in_sentence(w)


def in_python(text: str):
    tree = ast.parse(text)
    docs = {id(n.body[0].value) for n in ast.walk(tree) if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and n.body and isinstance(n.body[0], ast.Expr)}
    parts = {id(v) for n in ast.walk(tree) if isinstance(n, ast.JoinedStr) for v in n.values}
    for n in ast.walk(tree):
        if isinstance(n, ast.JoinedStr):
            yield from in_sentence("".join(v.value if isinstance(v, ast.Constant) else "<value>" for v in n.values))
        elif isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs | parts:
            yield from in_sentence(n.value)
    for t in tokenize.generate_tokens(io.StringIO(text).readline):
        if t.type == tokenize.COMMENT:
            yield from in_sentence(t.string)


def examples():
    """(file, example, is a bare name accepted)"""
    # What a commit holds or could hold. Samples are test input, dist is generated, and the research notes tell about other projects and earlier versions
    out = subprocess.run(["git", "ls-files", "-z", "-c", "-o", "--exclude-per-directory=.gitignore"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    for rel in sorted(set(filter(None, out.split("\0")))):
        f = ROOT / rel
        if rel.startswith(("tools/samples/", "handbook/dist/", "docs/research/", ".claude/")) or not f.is_file():
            continue
        if f.suffix == ".md":
            found, names = in_markdown, True
        elif f.suffix == ".py" and rel.startswith(("tools/src/", "tools/examples/")):
            found, names = in_python, True
        elif f.name == "Dockerfile" or f.suffix == ".Dockerfile":
            found, names = in_dockerfile, False
        elif f.suffix in (".yaml", ".yml", ".sh") or rel.startswith("tools/hooks/"):
            found, names = in_sentence, False
        else:
            continue
        for e in found(f.read_text(encoding="utf-8")):
            yield rel, e, names


def test_every_example_can_be_parsed(parser):
    found = list(examples())
    bad = [f"{f}：adss {e}\n    {why}" for f, e, names in found if (why := problem(parser, e, names))]
    assert not bad, "\n" + "\n".join(bad)
    assert {Path(f).suffix for f, *_ in found} >= {".md", ".py", ".yaml", ".yml", ".json"} and len(found) > 200, "the examples are not found any more"
    assert [e for f, e, _ in found if f == "tools/deploy/Dockerfile"] == ["mr-audit serve --help"], "the command of the image is not checked"


# ---------- the check fails when it should ----------

@pytest.mark.parametrize("text", [
    "mr-audit", "secrets", "secrets put …", "secrets put <名称> --agent <Agent> --owner <负责人>   # 值从终端读取", "secrets scan . --history && echo ok", "install skill <目录[#ref]> --client claude|codex",
    "agent-admit <卡片.yaml> [--package <目录>] [-- <命令>]", 'mr-audit serve --gitlab "$$URL" --group "$$GROUP" --mode "$$MODE"', "id create <Agent> --asset <a> --owner <b> --mode <方式> --grant <c>", "scan --help"])
def test_a_correct_example_passes(parser, text):
    assert problem(parser, text) == ""


@pytest.mark.parametrize("text,why", [
    ("gone", "invalid choice"), ("gone …", "没有这个子命令"), ("secrets gone …", "没有这个子命令"), ("id issue <Agent>", "invalid choice"), ("secrets put", "--agent"), ("secrets scan --history", "path"),
    ("mr-audit setup --group <群组>", "--hook"), ("mr-audit setup --group <群组> --undo", "--hook"), ("mr-audit setup --gone …", "没有这个参数"), ("secrets scan . --gone", "unrecognized"),
    ("mr-audit serve --mode warn", "invalid choice"), ("install skill x --client claude|other", "other"), ("secrets put <名称> [--agent <Agent>]", "--agent"), ("secrets put 'a", "引号")])
def test_a_wrong_example_fails(parser, text, why):
    assert why in problem(parser, text)


def test_a_yaml_file_needs_the_whole_command(parser):
    assert problem(parser, "id", names=False) and not problem(parser, "id list", names=False)


def test_examples_are_found_where_people_read_them():
    assert list(in_markdown("```bash\n# adss a\ncd x && uv run adss b \\\n  --c <d>\nadss e; adss f\n```\n`adss g --h a\\|b` <!-- `adss i` --> adss j\n")) == ["a", "b --c <d>", "e; adss f", "f", "g --h a|b"]
    assert list(in_python('"""adss a"""\nx = f"先运行 adss b {y} --c，再试"\nz = "用 adss d <名称> 轮换" "（adss e）"  # adss f …\n')) == ["b <value> --c", "d <名称>", "e", "f …"]
    assert list(in_sentence("- {manual: 运行 adss a b}\ncmd: [sh, 'adss c \"$X\"']\n不是由 adss 安装，useradd adss && x")) == ["a b", 'c "$X"']


@pytest.mark.parametrize("text,want", [
    ('CMD ["adss", "mr-audit", "serve", "--help"]', ["mr-audit serve --help"]),
    ('ENTRYPOINT ["/app/bin/adss"]\nCMD ["gate", "run", "x y.yaml"]', ["gate run 'x y.yaml'"]),
    ('CMD ["adss", \\\n  "gone"]', ["gone"]),
    ('ENTRYPOINT ["sh", "-c"]\nCMD ["adss gone"]', ["gone"]),
    ('CMD ["adss", "a"]\nFROM x\nCMD ["adss", "b"]', ["a", "b"]),
    ('CMD adss gone\nRUN useradd adss && x', ["gone"])])
def test_the_command_of_an_image_is_found(text, want):
    assert list(in_dockerfile(text)) == want


def test_a_wrong_command_of_an_image_fails(parser):
    assert "invalid choice" in problem(parser, next(in_dockerfile('CMD ["adss", "mr-audit", "gone"]')), names=False)
