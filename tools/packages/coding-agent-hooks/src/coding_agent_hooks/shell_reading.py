"""A shell command line as the shell reads it: comments, here-documents, quoting and substitutions first, then commands, wrappers and redirections. Text only, nothing here looks at a file."""
from __future__ import annotations

import re
import shlex
from pathlib import Path

_SEPARATORS = {";", ";;", "&&", "||", "|", "&", "\n", "(", ")", "|&", "<(", ">("}
_OPERATOR = re.compile(r"[<>]\(|&>>|&>|>>|>&|>\||<<<|<<|<>|<&|[<>]|&&|\|\||\|&|;;|[;&|()]")
_ANSI = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "v": "\v"}


def _ansi_c(body: str) -> str:
    """The text of $'...'."""
    def one(m: re.Match) -> str:
        x = m[1]
        if x[0] in "xuU":
            return chr(min(int(x[1:], 16), 0x10FFFF))
        return chr(int(x, 8) & 0xFF) if x[0] in "01234567" else _ANSI.get(x, x)
    return re.sub(r"\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|U[0-9a-fA-F]{1,8}|[0-7]{1,3}|.)", one, body, flags=re.S)


def _closing(text: str, i: int) -> int:
    """Index of the ) that ends the $( whose content starts at i, or -1."""
    depth, quote = 1, ""
    while i < len(text):
        c = text[i]
        if c == "\\" and quote != "'":
            i += 1
        elif quote:
            quote = "" if c == quote else quote
        elif c in "'\"":
            quote = c
        elif c in "()":
            depth += 1 if c == "(" else -1
            if not depth:
                return i
        i += 1
    return -1


def lex(command: str) -> tuple[str, list[str], list[str]]:
    """What the shell itself does before it splits words: (one line of code, here-documents, substitutions inside double quotes).

    Comments end at the end of their line, a newline ends a command, a here-document is data, $'...' is decoded."""
    out: list[str] = []
    docs: list[str] = []
    subs: list[str] = []
    waiting: list[tuple[str, bool]] = []  # here-documents that start after this line
    broken = False  # an open ( or ` : the shell refuses the whole command, so there is nothing more to find
    i, n, inside, word, arith = 0, len(command), False, True, 0  # inside: in double quotes. word: a new word starts here
    while i < n:
        c = command[i]
        if c == "\\":
            if command[i + 1:i + 2] == "\n":
                i += 2
                continue
            out.append(command[i:i + 2])
            i, word = i + 2, False
            continue
        if c == "`" or c == "$" and command[i + 1:i + 2] == "(" and inside and command[i + 2:i + 3] != "(" and not broken:
            start = i + (1 if c == "`" else 2)
            end = command.find("`", start) if c == "`" else _closing(command, start)
            broken = end < 0
            if end >= 0 and inside:
                subs.append(command[start:end].replace("\\`", "`") if c == "`" else command[start:end])
                out.append(re.sub(r"[\"\\`]", "", command[i:end + 1]))
                i = end + 1
                continue
            if c == "`":
                out.append(" ; ")
                i, word = i + 1, True
                continue
        if c == '"':
            inside = not inside
        elif inside:
            pass
        elif c == "'" or c == "$" and command[i + 1:i + 2] == "'":
            m = re.compile(r"'[^']*'" if c == "'" else r"\$'((?:[^'\\]|\\.)*)'", re.S).match(command, i)
            if m:
                out.append(m[0] if c == "'" else shlex.quote(_ansi_c(m[1])))
                i, word = m.end(), False
                continue
        elif c == "#" and word:
            end = command.find("\n", i)
            i = n if end < 0 else end
            continue
        elif command.startswith("((", i) and (word or out[-1:] == ["$"]):
            arith += 1
        elif arith and command.startswith("))", i):
            arith -= 1
        elif not arith and command.startswith("<<", i) and command[i + 2:i + 3] != "<" and command[i - 1:i] != "<":
            if m := re.compile(r"<<(-?)[ \t]*((?:'[^'\n]*'|\"[^\"\n]*\"|\\.|[^\s'\"\\;&|<>()])+)").match(command, i):
                waiting.append((re.sub(r"['\"\\]", "", m[2]), bool(m[1])))
                i = m.end()
                continue
        elif c == "\n":
            i += 1
            for tag, tabs in waiting:
                lines, at, closed = [], i, False
                while at < n and not closed:
                    end = command.find("\n", at)
                    end = n if end < 0 else end
                    line = command[at:end].lstrip("\t") if tabs else command[at:end]
                    at, closed = end + 1, line == tag
                    if not closed:
                        lines.append(line)
                docs.append("\n".join(lines))
                i = min(at, n)
            waiting = []
            out.append(" ; ")
            word = True
            continue
        out.append(c)
        word = not inside and (c.isspace() or c in ";&|()")
        i += 1
    return "".join(out), docs, subs


def split(code: str) -> list[tuple[str, list[str]]]:
    """[(operator before the command, words)], and a bracket also without words, because a folder ends with it. shlex joins neighbouring operators, such as ");" or ";>"."""
    lex = shlex.shlex(code, posix=True, punctuation_chars=";&|()<>")
    lex.whitespace_split, lex.commenters = True, ""
    out: list[tuple[str, list[str]]] = [("", [])]
    for tok in lex:
        for t in _OPERATOR.findall(tok) if tok and not tok.strip(";&|()<>") else [tok]:
            if t in _SEPARATORS:
                out.append((t, []))
            else:
                out[-1][1].append(t)
    return [(op, seg) for op, seg in out if seg or op in ("(", ")", "<(", ">(")]


def folder(raw: list[str]) -> str:
    """The value of `env -C folder`, or nothing."""
    names = [Path(w).name for w in raw]
    rest = raw[names.index("env") + 1:] if "env" in names else []
    for a, b in zip(rest, rest[1:]):
        if not a.startswith("-") and "=" not in a:
            return ""
        if a in ("-C", "--chdir"):
            return b
        if m := re.match(r"(?:-C|--chdir=)(.+)", a):
            return m[1]
    return ""


# options of a wrapper that take a value; the other options stand alone
_WRAPPER_VALUES = {"sudo": {"-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T"}, "doas": {"-u", "-C"}, "timeout": {"-s", "-k"}, "gtimeout": {"-s", "-k"}, "nice": {"-n"},
                   "stdbuf": {"-i", "-o", "-e"}, "env": {"-u", "-C"}, "flock": {"-w", "-E"}, "ionice": {"-c", "-n"}, "chrt": set(), "setsid": set(), "xargs": {"-I", "-n", "-P", "-L", "-d", "-s", "-E"}}
_KEYWORDS = {"then", "do", "else", "elif", "if", "while", "until", "{", "}", "!", "coproc"}
_WRAPPERS = {"sudo", "doas", "command", "builtin", "env", "exec", "nohup", "time", "nice", "stdbuf", "xargs", "caffeinate", "timeout", "gtimeout",
             "setsid", "ionice", "chrt", "flock", "unbuffer"}


def strip(seg: list[str]) -> list[str]:
    """The command without variables, keywords and wrappers in front of it."""
    i, n = 0, len(seg)  # an index, not a shorter list at each step: a line of many `a=` words must not take long
    while i < n and (re.match(r"\w+=", seg[i]) or seg[i] in _KEYWORDS or Path(seg[i]).name in _WRAPPERS):
        wrapper = Path(seg[i]).name
        i += 1
        while wrapper in _WRAPPER_VALUES and i < n and seg[i].startswith("-"):  # sudo -u deploy vercel
            i += 2 if seg[i] in _WRAPPER_VALUES[wrapper] else 1
        if wrapper in ("timeout", "gtimeout", "flock", "chrt"):
            i += 1  # the duration, the lock file or the priority
    return seg[i:]


def operands(args: list[str]) -> list[str]:
    """Words that can be a path: arguments, the value of --option=value or key=value, and a value glued to a short option."""
    out = []
    for a in args:
        if not a.startswith("-"):
            out.append(a)
        if "=" in a:
            out.append(a.split("=", 1)[1])
        elif re.match(r"-[A-Za-z].", a):
            out.append(a[2:])
    return [a for a in out if a]


def redirections(seg: list[str]) -> tuple[list[str], list[str], list[str], list[str]]:
    """(words without redirections, files written, files read, here-strings)."""
    words, writes, reads, strings = [], [], [], []
    i = 0
    while i < len(seg):
        t = seg[i]
        if t and not t.strip("<>&|"):
            to = seg[i + 1] if i + 1 < len(seg) else ""
            if t == "<<<":
                strings.append(to)
            elif ">" in t and not (t == ">&" and re.fullmatch(r"\d+|-", to)):
                writes.append(to)
            elif t == "<":
                reads.append(to)
            if words and words[-1].isdigit():
                words.pop()  # the 2 of 2>file
            i += 2
            continue
        words.append(t)
        i += 1
    return words, writes, reads, strings


def git_parts(args: list[str]) -> tuple[list[str], list[str]]:
    """(global options, the subcommand and its arguments). A value of a global option (-C status) is not a subcommand."""
    i = 0
    while i < len(args) and args[i].startswith("-"):
        i += 2 if args[i] in ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env") else 1
    return args[:i], args[i:]
