"""A command read as a shell reads it: comments are gone, $'...' is decoded, here-documents and command substitutions are taken out, and the programs that only start another one are removed.

For the intents (K08). shell_syntax in inspection_runtime cuts a line into its simple commands and nothing more; it stays the reader of the hook (K03).
"""
from __future__ import annotations

import re
import shlex
from bisect import bisect_left
from functools import lru_cache
from pathlib import Path

from inspection_runtime.shell_syntax import SHELLS, inline_code

KEYWORDS = {"do", "then", "else", "elif", "if", "while", "until", "!", "{", "time"}  # a command can follow each of these
# A program that starts the command after it: its options that take a value, and how many words of its own come first.
WRAPPERS = {
    "sudo": ("-u -g -h -p -C -D -R -T -r -t -U --user --group --host --prompt --chdir --chroot --role --type --other-user", 0), "doas": ("-u -C", 0), "env": ("-u -C --unset --chdir", 0),
    "timeout": ("-s -k --signal --kill-after", 1), "gtimeout": ("-s -k --signal --kill-after", 1), "nice": ("-n --adjustment", 0), "ionice": ("-c -n -p", 0), "stdbuf": ("-i -o -e", 0),
    "xargs": ("-I -n -P -L -d -s -E -a", 0), "time": ("-f -o --format --output", 0), "exec": ("-a", 0), "caffeinate": ("-t -w", 0), "command": ("", 0), "builtin": ("", 0), "nohup": ("", 0),
    "setsid": ("", 0), "coproc": ("", 0), "unbuffer": ("", 0), "watch": ("-n --interval", 0), "xvfb-run": ("-s -n -f -e -p -w --server-args --server-num", 0), "flock": ("-w -E --timeout", 1),
    "taskset": ("", 1), "chroot": ("", 1), "faketime": ("", 1), "strace": ("-o -e -p -s", 0), "cross-env": ("", 0), "dotenv": ("-e -f -c -v -p", 0), "sshpass": ("-p -f", 0), "corepack": ("", 0), "busybox": ("", 0),
    "parallel": ("-j -a -N --jobs --colsep", 0)}


@lru_cache(maxsize=2048)
def program(word: str) -> str:
    """The name of a program, without its folder, version and Windows ending."""
    name = "sh" if re.match(r"\$\{?SHELL\b", word) else Path(word).name.lower().removesuffix(".exe")
    return "python3" if re.fullmatch(r"(?:python|pypy)[\d.]+", name) else "node" if name == "nodejs" else name


def after_options(args: list[str], values, words: int = 0) -> list[str]:
    """What is left after options, assignments and `words` words of its own."""
    rest = list(args)
    while rest:
        if rest[0] == "--":
            return rest[1:]
        if rest[0].startswith("-") and len(rest[0]) > 1:
            rest = rest[2:] if rest[0] in values else rest[1:]
        elif re.match(r"\w+=", rest[0]):
            rest = rest[1:]
        elif words:
            words, rest = words - 1, rest[1:]
        else:
            break
    return rest


NOBODY = "\0"  # stands for a command wrapped more often than anybody does by hand


def unwrap(seg: list[str]) -> list[str]:
    """Take away assignments, keywords and the programs that only start another one."""
    for _ in range(40):
        if not seg:
            return seg
        exe, args = program(seg[0]), seg[1:]
        if re.match(r"\w+=", seg[0]) or seg[0] in KEYWORDS and exe != "time":
            seg = args
        elif exe == "function":  # function name { command; }
            seg = args[1:]
        elif exe == "env" and (k := next((n for n, a in enumerate(args) if re.match(r"-S|--split-string", a)), None)) is not None:
            text = re.sub(r"^(?:-S|--split-string=?)", "", args[k])
            seg = [*(split_words(text) if text else split_words(args[k + 1]) if args[k + 1:] else []), *args[k + 1 + (not text):]]
        elif exe in WRAPPERS:
            if exe == "command" and args[:1] and args[0] in ("-v", "-V"):
                return []
            values, words = WRAPPERS[exe]
            seg = after_options(args, values.split(), words)
        else:
            return seg
    return [NOBODY]


def split_words(text: str) -> list[str]:
    try:
        return shlex.split(text)
    except ValueError:
        return text.split()


_PIECE = re.compile(r"""\\[\s\S]|\$'(?:\\.|[^'\\])*'|'[^']*'|"|\$\(\(|\$\(|`|(?<![^\s;&|()<>])\#[^\n]*|<<<|<<-?[ \t]*(?:'([^'\n]+)'|"([^"\n]+)"|([\w.-]+))|\n""", re.S)
_INSIDE = re.compile(r'\\[\s\S]|"|\$\((?!\()|`')
_BRACKETS = re.compile(r"""\\[\s\S]|'[^']*'|"(?:\\[\s\S]|[^"\\])*"|[()]""")
_FINDS = re.compile(r"\s*(?:which|command\s+-v|type\s+-p|echo)\s+([\w./-]+)\s*")
_ANSI = {"n": "\n", "t": "\t", "r": "\r", "a": "", "b": "", "e": "", "f": "", "v": ""}


def _ansi(text: str) -> str:
    """What $'...' stands for."""
    def one(m: re.Match) -> str:
        if m[1] or m[2] or m[3]:
            return chr(int(m[1] or m[2], 16) if m[1] or m[2] else int(m[3], 8) & 0xFF)
        return _ANSI.get(m[4], m[4])
    return re.sub(r"\\(?:x([0-9A-Fa-f]{1,2})|[uU]([0-9A-Fa-f]{1,4})|([0-7]{1,3})|([\s\S]))", one, text)


class Reader:
    """Read a command as a shell does, up to its words: comments are gone, $'...' is decoded, and here-documents and command substitutions are taken out."""

    def __init__(self, command: str):
        self.text, self.inner, self.docs = command, [], []  # docs: (the line that starts it, the body, whether the body is expanded)
        self.lines: dict[str, list[int]] | None = None
        self.open = True  # False after a $( without an end: the rest is not searched for it again
        self.ticks = [m.start() for m in re.finditer(r"(?<!\\)`", command)]
        self.out = self.read()

    def closing(self, pos: int) -> int:
        """Position after the ) that closes a $( whose text starts at `pos`, or -1."""
        depth = 1
        while self.open and (m := _BRACKETS.search(self.text, pos)):
            pos = m.end()
            depth += (m[0] == "(") - (m[0] == ")")
            if depth == 0:
                return pos
        self.open = False
        return -1

    def taken(self, start: int, tick: bool) -> tuple[str, int] | None:
        """The substitution at `start` is noted; what stands in its place, and where the text goes on."""
        if tick:
            k = bisect_left(self.ticks, start + 1)
            if k == len(self.ticks):
                return None
            end, code = self.ticks[k] + 1, self.text[start + 1:self.ticks[k]].replace("\\`", "`")
        else:
            end = self.closing(start + 2)
            if end == -1:
                return None
            code = self.text[start + 2:end - 1]
        self.inner.append(code)
        # Its output is not known. "$(dirname "$0")/b.sh" is a file, whatever the folder is. Anywhere else it stays a variable, never a folder: git push $(cat address)
        return m[1] if (m := _FINDS.fullmatch(code)) else "." if self.text.startswith(("/", '"/'), end) else "$_", end

    def body(self, pos: int, tag: str) -> tuple[int, int] | None:
        """(end of the body, start of what follows) of a here-document whose body starts at `pos`."""
        if self.lines is None:
            self.lines, at = {}, 0
            for line in self.text.split("\n"):
                self.lines.setdefault(line.strip(), []).append(at)
                at += len(line) + 1
        found = self.lines.get(tag, [])
        k = bisect_left(found, pos)
        if k == len(found):
            return None
        end = self.text.find("\n", found[k])
        return found[k], len(self.text) if end == -1 else end

    def read(self) -> str:
        out, pos, text, waiting, line = [], 0, self.text, [], 0
        while m := _PIECE.search(text, pos):
            out.append(text[pos:m.start()])
            pos, piece = m.end(), m[0]
            if piece == "\\\n":
                continue
            if piece == "\n":
                head = "".join(out[line:])
                for tag, expands in waiting:
                    if where := self.body(pos, tag):
                        self.docs.append((head, text[pos:where[0]], expands))
                        pos = where[1]
                waiting = []
                out.append(" ; ")
                line = len(out)
            elif piece == '"':
                pos = self.quoted(pos, out)
            elif piece in ("$(", "`"):
                if got := self.taken(m.start(), piece == "`"):
                    out.append(got[0])
                    pos = got[1]
                else:
                    out.append(piece)
            elif piece.startswith("$'"):
                out.append(shlex.quote(_ansi(piece[2:-1])))
            elif piece.startswith("<<") and piece != "<<<":
                waiting.append((m[1] or m[2] or m[3], m[3] is not None))
                out.append(" ")
            elif not piece.startswith("#"):
                out.append(piece)
        return "".join([*out, text[pos:]])

    def quoted(self, pos: int, out: list[str]) -> int:
        """Text in double quotes, where substitutions run too."""
        out.append('"')
        while m := _INSIDE.search(self.text, pos):
            out.append(self.text[pos:m.start()])
            pos = m.end()
            if m[0] in ("$(", "`") and (got := self.taken(m.start(), m[0] == "`")):
                out.append(got[0])
                pos = got[1]
            else:
                out.append(m[0])
                if m[0] == '"':
                    return pos
        return pos


def simple_commands(command: str) -> list[tuple[bool, list[str]]]:
    """(whether it reads the output of the one before, its words) of each simple command."""
    lex = shlex.shlex(command, posix=True, punctuation_chars=";&|()<>")
    lex.whitespace_split, lex.commenters = True, ""
    out: list[tuple[bool, list[str]]] = [(False, [])]
    try:
        for tok in lex:
            if tok in (";", "&&", "||", "|", "&", "(", ")", "|&") or tok and not tok.strip(";&|()"):
                out.append((tok in ("|", "|&"), []))
            else:
                out[-1][1].append(tok)
    except ValueError:  # an open quote: read it line by line, as well as it goes
        out = [(False, ln.split()) for ln in re.split(r"[\n;]|&&|\|\|?", command)]
    return [(piped, seg) for piped, seg in out if seg]


_VALUE_FIRST = {"python3": ("-W", "-X"), "node": ("-r", "--require", "--import"), "ruby": ("-r", "-I"), "perl": ("-I",), "php": ("-d",)}  # options that stand before the code and take a value


def one_line_program(exe: str, args: list[str]) -> str | None:
    """The code of `python -c CODE`, also with joined options such as -uc or -pe, and --eval=CODE."""
    exe = "python3" if exe in ("python", "py") else exe
    letters, values = {"python3": "c", "php": "r", "node": "ep", "perl": "eE"}.get(exe, "e"), _VALUE_FIRST.get(exe, ())
    skip = False
    for n, a in enumerate(args):
        if skip:
            skip = False
        elif a.startswith("--eval="):
            return a.partition("=")[2]
        elif a in ("--eval", "--print", "--command") or re.fullmatch(rf"-[A-Za-z]{{0,4}}[{letters}]", a) or not n and (exe, a) in (("deno", "eval"), ("rails", "runner")):
            return args[n + 1] if args[n + 1:] else ""
        elif a in values:
            skip = True
        elif not a.startswith("-"):
            return next((b for x, b in zip(args[n:], args[n + 1:]) if x == "-c"), None) if "manage.py" in (exe, Path(a).name) else None  # manage.py shell -c CODE
    return None


def reads_code(seg: list[str]) -> str:
    """"shell" or "code" when this command runs what comes on its standard input."""
    exe, args = program(seg[0]) if seg else "", seg[1:]
    if any(not a.startswith("-") for a in args) and "-s" not in args:
        return ""
    return "shell" if exe in SHELLS and inline_code(args) is None else "code" if exe in ("python", "python3", "node", "ruby", "php", "perl") and one_line_program(exe, args) is None else ""


def without_redirections(seg: list[str]) -> list[str]:
    """Without redirections, which may stand anywhere: `> log vercel --prod`."""
    out, n = [], 0
    while n < len(seg):
        if re.fullmatch(r"[<>&|]*[<>][<>&|]*", seg[n]):
            if out and out[-1].isdigit():
                out.pop()  # the 2 of 2>&1
            n += 2
        else:
            out.append(seg[n])
            n += 1
    return out
