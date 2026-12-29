"""The commands that people read are the commands that the code has. This uses the parsers that the installed programs really start; handbook/site/checks/check.mjs only reads the source text.

1. P00 and the code name the same commands.
2. Every example in the handbook, the other Markdown pages, the YAML and JSON files, the shell scripts, the image and the messages of the code can be parsed.
   A command written as a list of words (["tool-gateway", "policy", …]) is an example too. Nothing is run.
3. A file of a kind that this test does not read may not hold a command.
4. A program that is neither one of ours nor in OTHERS is found: after `uv run`, at the start of a command in a ```bash block, and in `<program> <task>` when
   the task is one of ours. Not found: another name with a word that is no task, in a sentence, in `code`, or in a list of words (["gone", "x"]).
5. The name of the project with a word after it is not a command: in the examples of 2, anywhere in a Markdown page, and in every file of 3, also in Python docstrings and YAML comments.
   Not found: the two words with a tag or a line break between them.

How to write an example, so that this test can read it:
  <…>      a value that the reader fills in. "$VAR" is the same
  a|b      one of several values. Each of them is tried
  [ … ]    an optional part. The example is tried with it and without it
  …        at the end: arguments are left out on purpose. The subcommand and the options that are written must still exist
A name without arguments (`development-review merge-request`) is the name of a tool, not an example. In YAML files it is not accepted: there a person looks for the next step."""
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
import yaml

from inspection_runtime import cli_support
from tool_testing.commands import PROGRAMS, full_names, parser as parser_of, subcommands
from tool_testing.places import TOOLS

ROOT = TOOLS.parent
P00 = ROOT / "handbook/content/capabilities/P00-overview.md"
VALUE = "1"  # stands for <…>, and is a valid text, path and number


@pytest.fixture(scope="module")
def parser():
    """{program: its parser}, with every module loaded. A parser raises instead of ending the process, and accepts VALUE where only some words are allowed."""
    check = argparse.ArgumentParser._check_value

    def error(self, message):
        raise ValueError(f"{self.prog}: {message}")

    def value(self, action, v):
        if isinstance(action, argparse._SubParsersAction) or str(v) != VALUE:
            check(self, action, v)

    with pytest.MonkeyPatch.context() as m:
        m.setattr(cli_support.Parser, "error", error)
        m.setattr(argparse.ArgumentParser, "_check_value", value)
        yield {p: parser_of(p) for p in PROGRAMS}


def test_p00_names_every_command_and_no_other():
    text = P00.read_text(encoding="utf-8")
    cells = re.findall(r"^\| K\d\d \| .*\| ([^|]+) \|$", text, re.M)
    shared = re.search(r"^### [\d.]+ 公共入口\n(.*?)(?=^##)", text, re.M | re.S)[1]
    cells += re.findall(r"^\| (`[a-z -]+`) \| [^|]+ \|$", shared, re.M)
    assert set(full_names()) == {c for cell in cells for c in re.findall(r"`([a-z -]+)`", cell)}


def problem(parser, text: str, names: bool = True) -> str:
    """Why the example cannot be run, or "". `text` starts with the name of the program."""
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
    if "--" in words:  # cli_support.run() cuts the command of another program off here
        words = words[:words.index("--")]
    left_out = bool(words) and words[-1] in ("…", "...")
    if left_out:
        words.pop()
    if words[:1] and words[0] not in parser:
        return f"没有这个程序：{words[0]}"
    p, path = parser[words[0]], words[:1]
    while words[len(path):] and words[len(path)] in subcommands(p):
        path.append(words[len(path)])
        p = subcommands(p)[path[-1]]
    rest = words[len(path):]
    if left_out or names and not rest and (" ".join(path) in full_names() or subcommands(p)):
        if rest and subcommands(p) and not rest[0].startswith("-"):
            return f"没有这个子命令：{' '.join(words)}"
        known = {o for a in p._actions for o in a.option_strings}
        return "".join(f"没有这个参数：{w} " for w in rest if w.startswith("--") and w.split("=")[0] not in known)
    for one in itertools.product(*(w.split("\x01") for w in words)):
        try:
            parser[one[0]].parse_args(list(one[1:]))
        except ValueError as e:
            return str(e)
        except SystemExit:  # --help
            pass
    return ""


NAMES = (*PROGRAMS, "adss")  # the project has the last name and no program has it, so problem() refuses it
PROGRAM = "(?:" + "|".join(sorted(NAMES, key=len, reverse=True)) + ")"
# A task can have the name of a program: in `configuration-checks model-gateway x.yaml` the program is the first one
TASK = "".join(f"(?<!{name.removesuffix(task)})" for name in full_names() for _, _, task in [name.partition(" ")] if task in PROGRAMS)
RUN = re.compile(rf"{TASK}(?:^|(?<=[\s;&|(]))(?:uv run (?:--[\w-]+(?: tools)? )*)?({PROGRAM}) ")


def in_markdown(text: str):
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    fence = re.compile(r"^([ >]*)(`{3,}|~{3,})[^\n]*\n(.*?)^[ >]*\2[ \t]*$", re.M | re.S)
    for m in fence.finditer(text):
        for line in re.sub(r"\s*\\\n\s*", " ", m[3]).split("\n"):
            code, _, note = re.sub(r"(^|\s)#", "\0", line, count=1).partition("\0")
            yield from (code[c.start(1):] for c in RUN.finditer(code))
            yield from in_sentence(note)
    for m in re.finditer(r"(`+)(.+?)\1", fence.sub("", text)):
        span = m[2].replace("\\|", "|")  # in a table
        yield from (span[c.start(1):] for c in RUN.finditer(span))


# In a sentence the example ends where the Chinese text goes on
SENTENCE = re.compile(rf"{TASK}(?<![\w./-])({PROGRAM}) ((?:<[^<>\n]*>|[\x20-\x3b\x3d\x3f-\x5f\x61-\x7e…])+)")


def in_sentence(text: str):
    for m in SENTENCE.finditer(html.unescape(text)):
        e = m[2].strip()
        while e and (e[-1] in ".,;:" or e[-1] in ")]}" and e.count(e[-1]) > e.count("([{"[")]}".index(e[-1])]) or e[-1] in "'\"`" and e.count(e[-1]) % 2):
            e = e[:-1].rstrip()
        if re.match(r"(?:--)?[a-z]", e):  # a tool with one task starts with an option
            yield f"{m[1]} {e}"


def in_dockerfile(text: str):
    """CMD and ENTRYPOINT as a list of words. Together they are one command. Other lines, and a command inside a shell word, are read as text."""
    note, start = re.compile(r"^\s*#.*\n?", re.M), {}
    for m in note.finditer(text):
        yield from in_sentence(m[0])
    for line in re.sub(r"\\\n\s*", " ", note.sub("", text)).split("\n"):
        if re.match(r"\s*FROM\s", line, re.I):  # a new stage starts without a command
            yield from in_words(start.get("ENTRYPOINT", []) + start.get("CMD", []))
            start = {}
        m = re.match(r"\s*(CMD|ENTRYPOINT)\s+(\[.*\])\s*$", line, re.I)
        if m:
            start[m[1].upper()] = json.loads(m[2])
        else:
            yield from in_sentence(line)
    yield from in_words(start.get("ENTRYPOINT", []) + start.get("CMD", []))


STARTER = re.compile(r"uvx?|env|python[\d.]*")  # programs that start the program named after them


def argv(words: list) -> str | None:
    """The example in a command that is written as a list of words. None when the list starts another program."""
    words = [w if isinstance(w, str) else VALUE for w in words]
    for i, w in enumerate(words):
        if Path(w).name in NAMES and (i == 0 or STARTER.fullmatch(Path(words[0]).name) and words[i - 1] != "--project"):
            return shlex.join([Path(w).name, *words[i + 1:]])
    return None


def in_words(words: list):
    if (e := argv(words)) is not None:
        yield e
    else:
        for w in words:
            yield from in_sentence(str(w))


def in_data(x, inside=()):
    """Lists of words in parsed YAML or JSON. An entrypoint and a command, or a command and its arguments, are one command."""
    if id(x) in inside:  # a YAML alias to a part around it, as in openclaw_settings.yaml
        return
    inside = (*inside, id(x))
    if isinstance(x, dict):
        rest = dict(x)
        for first, then in (("entrypoint", "command"), ("command", "args")):
            a, b = (([v] if isinstance(v := x.get(k), str) and " " not in v else v) for k in (first, then))
            if isinstance(a, list) and a and all(isinstance(w, (str, int, float)) for w in a):
                more = b if isinstance(b, list) else []
                if (e := argv([*a, *more])) is not None:
                    yield e
                    rest.pop(first), rest.pop(then, None)
                    break
        for v in rest.values():
            yield from in_data(v, inside)
    elif isinstance(x, list):
        if (e := argv([w if isinstance(w, str) else None for w in x])) is not None:
            yield e
        else:
            for v in x:
                yield from in_data(v, inside)


class AnyTag(yaml.SafeLoader):
    """GitLab has its own tags, such as !reference. Their content is read like other content."""


AnyTag.add_multi_constructor("", lambda load, tag, node: load.construct_mapping(node, True) if isinstance(node, yaml.MappingNode) else load.construct_sequence(node, True) if isinstance(node, yaml.SequenceNode) else node.value)


def in_script(text: str):
    """A shell script or a YAML file as text. A line that ends in a backslash goes on in the next one."""
    yield from in_sentence(re.sub(r"\s*\\\n\s*", " ", text))


def in_yaml(text: str):
    yield from in_script(text)
    for doc in yaml.load_all(text, AnyTag):
        yield from in_data(doc)


def in_json(text: str):
    def strings(x):
        if isinstance(x, (dict, list)):
            for v in x.values() if isinstance(x, dict) else x:
                yield from strings(v)
        elif isinstance(x, str):
            yield from in_script(x)
    data = json.loads(text)
    yield from strings(data)
    yield from in_data(data)


def in_python(text: str):
    tree = ast.parse(text)
    docs = {id(n.body[0].value) for n in ast.walk(tree) if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and n.body and isinstance(n.body[0], ast.Expr)}
    parts = {id(v) for n in ast.walk(tree) if isinstance(n, ast.JoinedStr) for v in n.values}
    for n in ast.walk(tree):
        if isinstance(n, ast.JoinedStr):
            yield from in_sentence("".join(v.value if isinstance(v, ast.Constant) else "<value>" for v in n.values))
        elif isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs | parts:
            yield from in_sentence(n.value)
        elif isinstance(n, (ast.List, ast.Tuple)) and len(n.elts) > 1 and (e := argv([v.value if isinstance(v, ast.Constant) else None for v in n.elts])) is not None:
            yield e
    for t in tokenize.generate_tokens(io.StringIO(text).readline):
        if t.type == tokenize.COMMENT:
            yield from in_sentence(t.string)


def reader(rel: str):
    """(how to read this file, is a bare name accepted), or None for a file that holds no example."""
    f = Path(rel)
    if f.suffix == ".md":
        return in_markdown, True
    if f.suffix == ".py":
        return (in_python, True) if rel.startswith(("products/packages/", "products/frameworks/", "products/examples/", "products/bench/", "products/deploy/")) else None
    if f.name == "Dockerfile" or f.suffix == ".Dockerfile":
        return in_dockerfile, False
    return {".yaml": (in_yaml, False), ".yml": (in_yaml, False), ".sh": (in_script, False), ".json": (in_json, True)}.get(f.suffix)


def files():
    """What a commit holds or could hold. Samples are test input, dist is generated, and the research notes tell about other projects."""
    out = subprocess.run(["git", "ls-files", "-z", "-c", "-o", "--exclude-per-directory=.gitignore"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    for rel in sorted(set(filter(None, out.split("\0")))):
        if not rel.startswith(("products/samples/", "handbook/dist/", "docs/research/", ".claude/", "products/tests/")) and not re.match(r"products/(?:packages|frameworks)/(?:tool-testing|[^/]+/tests)/", rel) and (ROOT / rel).is_file():
            yield rel


def examples():
    """(file, example, is a bare name accepted)"""
    for rel in files():
        if how := reader(rel):
            for e in how[0]((ROOT / rel).read_text(encoding="utf-8")):
                yield rel, e, how[1]


# These files start a program themselves. An example that is not found there is a command that nobody checks
STARTS = {"products/hooks/hooks.json": 4, "products/hooks/codex.json": 4, "products/deploy/services/merge-request-audit/compose.yaml": 1, "products/deploy/Dockerfile": 1, "products/deploy/pipelines/gitlab/gitlab-mr-audit.yml": 2, "products/deploy/pipelines/github/github-component-scan.yml": 2, "products/deploy/pipelines/gitlab/gitlab-component-scan.yml": 2, ".github/workflows/scan-and-publish-handbook.yml": 1}
UNREAD_GAP = r"""["',\s]+"""


# `docker run … adss component-trust scan .` names the image and then one of our programs
PROJECT = re.compile(rf"""(?<![\w./:-])adss(?:[ \t]+(?:\\\n[ \t]*)?|["'],[ \t]*["'])(?!(?:{'|'.join(PROGRAMS)})(?![\w-]))[a-z][\w-]*(?![\w-]|["']\s*:)""")


def project_as_program(text: str) -> str:
    m = PROJECT.search(text)
    return m[0] if m else ""


def unread(text: str) -> str:
    """A command in a file of a kind that has no reader."""
    m = re.search(rf"(?<![\w./-])(?:{'|'.join(c.replace(' ', UNREAD_GAP) for c in full_names() if ' ' in c)})(?![\w-])", text)
    return m[0] if m else ""


# The programs of others in the ```bash blocks of the pages. Add one here when a page needs it
OTHERS = set("cd chmod claude cp curl docker echo env export git grep install mkdir mktemp node npm pkgbuild plutil python source sudo test touch uv".split())
TASKS = {name.split()[1] for name in full_names() if " " in name}
FIRST = re.compile(r"""(?:^|&&|\|\||[;|(])\s*(?:(?:sudo|[A-Z_]+=(?:"[^"]*"|<[^>]*>|\S*))\s+)*([a-z][\w-]*)(?=\s|$)""")


def unknown_programs(text: str, markdown: bool = True) -> set[str]:
    """Programs that a page or a file starts and that nobody has. What exists now decides, so a name that is gone needs no list."""
    found = set(re.findall(r"uv run (?:--[\w-]+(?: products|[ =]\"[^\"]*\")? )*([a-z][\w-]*)(?![\w./-])", text)) - {*PROGRAMS, "python", "pytest"}
    if not markdown:
        return found
    for block in re.findall(r"^[ >]*```(?:bash|sh|shell)\n(.*?)^[ >]*```", text, re.M | re.S):
        for line in re.sub(r"\s*\\\n\s*", " ", block).split("\n"):
            found |= set(FIRST.findall(re.sub(r"'[^']*'|(?<!=)\"[^\"]*\"|(^|\s)#.*", r"\1''", line.strip(" >")))) - {*PROGRAMS, *OTHERS}
    return found | {a for a, b in re.findall(r"`([a-z][\w-]*) ([a-z][\w-]*)[^`\n]*`", text) if b in TASKS and a not in {*PROGRAMS, *OTHERS, *TASKS}}


# ---------- find the examples ----------

def test_every_example_can_be_parsed(parser):
    found = list(examples())
    bad = [f"{f}：{e}\n    {why}" for f, e, names in found if (why := problem(parser, e, names))]
    assert not bad, "\n" + "\n".join(bad)
    assert {Path(f).suffix for f, *_ in found} >= {".md", ".py", ".yaml", ".yml", ".json"} and len(found) > 200, "the examples are not found any more"
    assert {f: n for f, least in STARTS.items() if (n := sum(f == g for g, *_ in found)) < least} == {}, "a file that starts a program is not checked"
    assert [e for f, e, _ in found if f == "products/deploy/Dockerfile"] == ["development-review merge-request serve --help"], "the command of the image is not checked"


def test_no_command_in_a_file_that_is_not_read():
    text = lambda f: (ROOT / f).read_bytes().decode("utf-8", "replace")
    assert {f: x for f in files() if not reader(f) and (x := unread(text(f)) or project_as_program(text(f)))} == {}


def test_no_file_starts_the_project():
    assert {f: x for f in files() if (x := project_as_program((ROOT / f).read_bytes().decode("utf-8", "replace")))} == {}


def test_every_program_that_a_page_starts_exists():
    assert {f: x for f in files() if (x := unknown_programs((ROOT / f).read_bytes().decode("utf-8", "replace"), f.endswith(".md")))} == {}


# ---------- the check fails when it should ----------

@pytest.mark.parametrize("text", [
    "development-review merge-request", "credential-management", "credential-management put …", "credential-management put <名称> --agent <Agent> --owner <负责人>   # 值从终端读取", "credential-management scan . --history && echo ok", "component-trust install skill <目录[#ref]> --client claude|codex",
    "agent-assessment admission <卡片.yaml> [--package <目录>] [-- <命令>]", 'development-review merge-request serve --gitlab "$$URL" --group "$$GROUP" --mode "$$MODE"', "nonhuman-identity agent create <Agent> --asset <a> --owner <b> --mode <方式> --grant <c>", "component-trust scan --help"])
def test_a_correct_example_passes(parser, text):
    assert problem(parser, text) == ""


@pytest.mark.parametrize("text,why", [
    ("component-trust gone", "invalid choice"), ("component-trust gone …", "没有这个子命令"), ("adss scan .", "没有这个程序"), ("credential-management gone …", "没有这个子命令"), ("nonhuman-identity agent issue <Agent>", "invalid choice"), ("credential-management put", "--agent"), ("credential-management scan --history", "path"),
    ("development-review merge-request setup --group <群组>", "--hook"), ("development-review merge-request setup --group <群组> --undo", "--hook"), ("development-review merge-request setup --gone …", "没有这个参数"), ("credential-management scan . --gone", "unrecognized"),
    ("development-review merge-request serve --mode warn", "invalid choice"), ("component-trust install skill x --client claude|other", "other"), ("credential-management put <名称> [--agent <Agent>]", "--agent"), ("credential-management put 'a", "引号")])
def test_a_wrong_example_fails(parser, text, why):
    assert why in problem(parser, text)


def test_a_yaml_file_needs_the_whole_command(parser):
    assert problem(parser, "nonhuman-identity agent", names=False) and not problem(parser, "nonhuman-identity agent list", names=False)


P = "content-labeling"  # stands for every program


def test_examples_are_found_where_people_read_them():
    assert list(in_markdown("```bash\n# content-labeling a\ncd x && uv run content-labeling b \\\n  --c <d>\ncontent-labeling e; content-labeling f\n```\n`content-labeling g --h a\\|b` <!-- `content-labeling i` --> content-labeling j\n")) == [f"{P} {x}" for x in ("a", "b --c <d>", "e; content-labeling f", "f", "g --h a|b")]
    assert list(in_python('"""content-labeling a"""\nx = f"先运行 content-labeling b {y} --c，再试"\nz = "用 content-labeling d <名称> 轮换" "（content-labeling e）"  # content-labeling f …\n')) == [f"{P} {x}" for x in ("b <value> --c", "d <名称>", "e", "f …")]
    assert list(in_sentence("- {manual: 运行 content-labeling a b}\ncmd: [sh, 'content-labeling c \"$X\"']\n不是由 content-labeling 安装，useradd content-labeling && x")) == [f"{P} a b", f'{P} c "$X"']


@pytest.mark.parametrize("text,want", [
    ('CMD ["content-labeling", "mr-audit", "serve", "--help"]', ["mr-audit serve --help"]),
    ('ENTRYPOINT ["/app/bin/content-labeling"]\nCMD ["gate", "run", "x y.yaml"]', ["gate run 'x y.yaml'"]),
    ('CMD ["content-labeling", \\\n  "gone"]', ["gone"]),
    ('ENTRYPOINT ["sh", "-c"]\nCMD ["content-labeling gone"]', ["gone"]),
    ('CMD ["content-labeling", "a"]\nFROM x\nCMD ["content-labeling", "b"]', ["a", "b"]),
    ('CMD content-labeling gone\nRUN useradd content-labeling && x', ["gone"])])
def test_the_command_of_an_image_is_found(text, want):
    assert list(in_dockerfile(text)) == [f"{P} {x}" for x in want]


def test_a_wrong_command_of_an_image_fails(parser):
    assert "invalid choice" in problem(parser, next(in_dockerfile('CMD ["content-labeling", "gone"]')), names=False)


@pytest.mark.parametrize("read,text", [
    (in_yaml, "command: [content-labeling, gone, --x]"), (in_yaml, "a:\n  - command:\n      - /app/bin/content-labeling\n      - gone\n      - --x\n"), (in_yaml, "entrypoint: [content-labeling]\ncommand: [gone, --x]"),
    (in_yaml, "containers: [{command: [content-labeling], args: [gone, --x]}]"), (in_yaml, "command: content-labeling\nargs: [gone, --x]"), (in_yaml, "x: !reference [a, b]\nscript:\n  - content-labeling gone --x\n"),
    (in_yaml, "a: &a\n  again: *a\n  command: [content-labeling, gone, --x]\n"), (in_yaml, "run: |\n  content-labeling gone \\\n    --x\n"), (in_yaml, "command: [uv, run, --frozen, content-labeling, gone, --x]"), (in_script, "exec content-labeling gone \\\n  --x\n"),
    (in_json, '{"mcpServers": {"a": {"command": "content-labeling", "args": ["gone", "--x"]}}}'), (in_json, '{"hooks": [{"command": "X=\\"a\\" uv run content-labeling gone --x"}]}'), (in_json, '{"run": ["content-labeling", "gone", "--x"]}'),
    (in_python, "run(['content-labeling', 'gone', '--x'])"), (in_python, "run(('uv', 'run', 'content-labeling', 'gone', '--x'))")])
def test_a_command_is_found_however_it_is_written(parser, read, text):
    found = list(read(text))
    assert found == [f"{P} gone --x"]
    assert "invalid choice" in problem(parser, found[0], names=False)


def test_a_value_that_the_code_puts_in_is_a_value():
    assert list(in_python("run(['component-trust', 'scan', str(path), '--llm', 'off'])")) == ["component-trust scan 1 --llm off"]


def test_a_list_for_another_program_is_not_ours():
    assert list(in_yaml("command: [grep, content-labeling, file]\nstages: [content-labeling-audit]\nargs: [--project, content-labeling]")) == []


@pytest.mark.parametrize("text", ["`uv run gone x`", "`uv run --project products gone x`", "`gone scan .`", "```bash\nexport A=1\ngone x\n```", "```bash\nA=<至少 16 个字符> B=\"$(x y)\" gone x  # y\n```", "   ```bash\n   cd x && gone y\n   ```"])
def test_a_program_that_nobody_has_is_found(text):
    assert unknown_programs(text) == {"gone"}


@pytest.mark.parametrize("text", ["`uv run component-trust scan .`", "`gone x`", "`claude mcp add x`", "`registry install`", "```bash\n# gone x\ncd x && sudo deploy/y.sh; echo 'gone; gone x'\n```", "```text\ngone x\n```"])
def test_a_program_of_others_and_other_text_are_not_reported(text):
    assert not unknown_programs(text)


@pytest.mark.parametrize("read,text", [(in_markdown, "`adss gone .`"), (in_yaml, "command: [adss, gone]"), (in_python, "x = '运行 adss gone 后再试'"), (in_script, "exec adss gone --x"), (in_dockerfile, 'CMD ["adss", "gone"]')])
def test_the_name_of_the_project_is_not_a_program(parser, read, text):
    assert [problem(parser, e, names=False) for e in read(text)] == ["没有这个程序：adss"]


@pytest.mark.parametrize("text", ['run = "tool-gateway mcp serve x"', '["tool-gateway", "policy"]', "$ development-review   merge-request serve"])
def test_a_command_in_an_unknown_kind_of_file_is_seen(text):
    assert unread(text)


@pytest.mark.parametrize("text", ['name = "adss-tools"', "src/tool_gateway/call_gateway.py", "adss.cli:main", "Agent 读写 adss 的状态目录", "docker build -t adss .", "docker run --rm adss component-trust scan .", 'image: adss\nports: []', "`adss-tools` x", "提交状态 adss/mr-audit", '{"name": "adss", "rules": []}'])
def test_other_uses_of_the_name_are_not_commands(text):
    assert not project_as_program(text)


@pytest.mark.parametrize("text", ["<code>adss scan .</code>", "# adss mr-audit serve", "或者先运行 adss scan 再看。", '["adss", "gone"]', "adss \\\n  gone", '"""Run adss gone first."""', '# ["adss", "gone-now"]'])
def test_the_project_as_a_program_is_seen_in_any_text(text):
    assert project_as_program(text)
