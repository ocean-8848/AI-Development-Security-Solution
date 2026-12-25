"""A shell command line as its simple commands, without the wrappers in front of them. For the hook (K03) and the intents (K08)."""
from __future__ import annotations

import re
import shlex

SHELLS = ("bash", "sh", "zsh", "dash", "ksh", "fish")
_SEPARATORS = {";", "&&", "||", "|", "&", "\n", "(", ")", "|&"}


def segments(command: str) -> list[list[str]]:
    lex = shlex.shlex(command.replace("\\\n", " ").replace("\n", " ; "), posix=True, punctuation_chars=";&|()<>")
    lex.whitespace_split = True
    out: list[list[str]] = [[]]
    for tok in lex:
        if tok in _SEPARATORS or tok and not tok.strip(";&|()"):  # shlex joins neighbours: ");" and "&&(" are one token
            out.append([])
        else:
            out[-1].append(tok)
    return [s for s in out if s]


# options of a wrapper that take a value; the other options stand alone
_WRAPPER_VALUES = {"sudo": {"-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T"}, "doas": {"-u", "-C"}, "timeout": {"-s", "-k"}, "gtimeout": {"-s", "-k"}, "nice": {"-n"},
                   "stdbuf": {"-i", "-o", "-e"}, "env": {"-u", "-C", "-S"}, "xargs": {"-I", "-n", "-P", "-L", "-d", "-s", "-E"}}


def strip_wrappers(seg: list[str]) -> list[str]:
    while seg and (re.match(r"\w+=", seg[0]) or seg[0] in ("sudo", "doas", "command", "builtin", "env", "exec", "nohup", "time",
                                                           "nice", "stdbuf", "xargs", "caffeinate", "timeout", "gtimeout")):
        wrapper, seg = seg[0], seg[1:]
        while wrapper in _WRAPPER_VALUES and seg and seg[0].startswith("-"):  # sudo -u deploy vercel
            seg = seg[2:] if seg[0] in _WRAPPER_VALUES[wrapper] else seg[1:]
        if wrapper in ("timeout", "gtimeout"):
            seg = seg[1:]  # the duration
    return seg


def inline_code(args: list[str]) -> str | None:
    """The command string of `sh -c CMD`, also with merged short options such as -lc, -ec or -xc."""
    for i, a in enumerate(args):
        if a == "--":
            return None
        if re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", a) and not a.startswith("--"):
            rest = [x for x in args[i + 1:] if not x.startswith("-") or x == "-"]
            return rest[0] if rest else ""
    return None
