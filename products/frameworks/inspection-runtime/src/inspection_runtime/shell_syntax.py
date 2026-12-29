"""A shell command line as its simple commands, without the wrappers in front of them. For the hook (K03) and the intents (K08)."""
from __future__ import annotations

import re
import shlex

SHELLS = ("bash", "sh", "zsh", "dash", "ksh", "fish")
_SEPARATORS = {";", "&&", "||", "|", "&", "\n", "(", ")", "|&"}
_BRACKETED = re.compile(r"[<>]\(|[()]|[^()<>]+|[<>]+(?!\()")


def segments(command: str) -> list[list[str]]:
    return [s for line in pipelines(command) for s in line]


def pipelines(command: str) -> list[list[list[str]]]:
    """As segments(), with the commands that a pipe joins kept together. `a <(b) | c` is one line: what b writes goes through a into c."""
    lex = shlex.shlex(command.replace("\\\n", " ").replace("\n", " ; "), posix=True, punctuation_chars=";&|()<>")
    lex.whitespace_split = True
    out: list[list[list[str]]] = [[[]]]
    inside: list[str] = []  # the open brackets: "<(" gives its output to the command around it, "(" does not
    for word in lex:
        for tok in _BRACKETED.findall(word) if not word.strip(";&|()<>") and ("(" in word or ")" in word) else [word]:  # shlex joins neighbours: ")|" is one token
            if tok in ("(", "<(", ">("):
                inside.append(tok)
            elif tok == ")" and inside and inside.pop() != "(":
                continue  # the command around it goes on
            if tok in ("|", "|&"):
                out[-1].append([])
            elif tok in _SEPARATORS or tok and not tok.strip(";&|()"):
                out.append([[]])
            else:
                out[-1][-1].append(tok)
    return [p for line in out if (p := [s for s in line if s])]


# options of a wrapper that take a value; the other options stand alone
_WRAPPER_VALUES = {"sudo": {"-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T"}, "doas": {"-u", "-C"}, "timeout": {"-s", "-k"}, "gtimeout": {"-s", "-k"}, "nice": {"-n"},
                   "stdbuf": {"-i", "-o", "-e"}, "env": {"-u", "-C", "-S"}, "xargs": {"-I", "-n", "-P", "-L", "-d", "-s", "-E"}}


def strip_wrappers(seg: list[str]) -> list[str]:
    i, n = 0, len(seg)  # an index, not a shorter list at each step: a line of many `a=` words must not take long
    while i < n and (re.match(r"\w+=", seg[i]) or seg[i] in ("sudo", "doas", "command", "builtin", "env", "exec", "nohup", "time",
                                                             "nice", "stdbuf", "xargs", "caffeinate", "timeout", "gtimeout")):
        wrapper = seg[i]
        i += 1
        while wrapper in _WRAPPER_VALUES and i < n and seg[i].startswith("-"):  # sudo -u deploy vercel
            i += 2 if seg[i] in _WRAPPER_VALUES[wrapper] else 1
        if wrapper in ("timeout", "gtimeout"):
            i += 1  # the duration
    return seg[i:]


def inline_code(args: list[str]) -> str | None:
    """The command string of `sh -c CMD`, also with merged short options such as -lc, -ec or -xc."""
    for i, a in enumerate(args):
        if a == "--":
            return None
        if re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", a) and not a.startswith("--"):
            rest = [x for x in args[i + 1:] if not x.startswith("-") or x == "-"]
            return rest[0] if rest else ""
    return None
