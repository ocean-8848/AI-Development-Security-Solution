"""K08 the addresses in a text that a person could click, and what is wrong with each. Resources that load by themselves are in content_inspection."""
from __future__ import annotations

import html
import ipaddress
import re
import unicodedata
from urllib.parse import unquote, urlsplit

from security_policies.content_inspection import loose_tags
from security_policies.text_security import host_matches, near, normalise

LINK_KINDS = ("denied", "lookalike", "ip", "credentials", "mismatch", "scheme", "malformed", "unlisted", "query")
_TLD = "com|cn|net|org|edu|gov|io|co|info|top|xyz|app|dev|cc|site|shop|online|invalid"
_SHOWN = re.compile(rf"(?:https?://|www\.)[^\s/<>\"']+|^\s*(?:[\w-]+\.)+(?:{_TLD})(?=[/:?#\s]|$)")  # link text that names a host
_BARE = re.compile(r"(?i)(?<![a-z0-9])(?:https?|ftp):[/\\]{1,3}[^\s<>\"'`，。；！？、）】》」”]+|(?<![a-z0-9@./-])www\.[^\s<>\"'`，。；！？、）】》」”]+")
_NAKED_NAME = re.compile(r"(?<![a-zA-Z0-9_@.-])(?:[a-zA-Z0-9_-]{1,63}\.){1,8}[a-zA-Z]{2,24}(?![a-zA-Z0-9_-])")  # \w would take Chinese text into the name
_DEST = re.compile(r"\s*(?:<([^<>\n]*)>|([^\s()<>]*(?:\([^\s()<>]*\)[^\s()<>]*)*))")
_TAIL = re.compile(r"[^)\n]{0,300}\)")
REMOVED_LINK = "[链接已移除]"
_COMMENT_END = re.compile(r"--!?>")
_TAG_NAME = re.compile(r"[^\s/>]*")
_ATTR_NAME = re.compile(r"[^\s/>=]*")
_UNQUOTED = re.compile(r"[^\s>]*")
_SPACE = re.compile(r"[\s/]*")
_WS = re.compile(r"\s*")
_STYLE_END = re.compile(r"</style", re.I)
_LEET = str.maketrans("01358", "oiebs")


def ascii_host(raw: str) -> str:
    """The host as a browser reads it, in ASCII form."""
    h = "".join(c for c in unquote(raw) if unicodedata.category(c) != "Cf")
    h = unicodedata.normalize("NFKC", h).replace("。", ".").replace("｡", ".").rstrip(".").lower()
    return h if h.isascii() else h.encode("idna").decode()


def _unicode_host(h: str) -> str:
    out = []
    for label in h.split("."):
        try:
            out.append(label[4:].encode().decode("punycode") if label.startswith("xn--") else label)
        except UnicodeError:
            out.append(label)
    return ".".join(out)


def _is_ip(h: str) -> bool:
    try:
        return bool(ipaddress.ip_address(h))
    except ValueError:  # browsers also read 127.1, 0x7f000001 and 2130706433 as addresses
        return bool(re.fullmatch(r"\d+|0x[0-9a-f]*", h.rsplit(".", 1)[-1]))


def _skeleton(h: str) -> str:
    return normalise(h).lower().translate(_LEET).replace("rn", "m").replace("vv", "w").replace("l", "i")


def _mixed(h: str) -> bool:
    """One label with Latin letters and letters of a script that looks like Latin."""
    def scripts(label):
        return {unicodedata.name(c, "?").split()[0] for c in label if c.isalpha()}
    return any("LATIN" in s and s & {"CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE"} for s in map(scripts, _unicode_host(h).split(".")))


def _lookalike(h: str, allow: list[str]) -> bool:
    if _mixed(h):
        return True
    for base in {p.removeprefix("*.") for p in allow}:
        if h == base or h.endswith("." + base):
            continue
        tail = _unicode_host(".".join(h.split(".")[-base.count(".") - 1:]))
        if near(tail, base) or _skeleton(tail) == _skeleton(base) or re.search(rf"(?:^|[.-]){re.escape(base)}(?:[.-]|$)", h):
            return True
    return False


def _judge_link(url: str, shown: str, allow: list[str], deny: list[str]) -> tuple[set[str], str]:
    """(kinds, the link without its query). `shown` is the link text."""
    url = re.sub(r"[\t\n\r]", "", html.unescape(url)).strip(" \f\x00\x0b").replace("\\", "/")
    url = re.sub(r"(?i)^(https?|ftp):/*", lambda m: m[1].lower() + "://", url)
    if url.lower().startswith("www."):
        url = "http://" + url
    try:
        p = urlsplit(url)
        scheme = p.scheme.lower()
        if scheme not in ("", "http", "https", "ftp"):
            return (set() if scheme in ("mailto", "tel") else {"scheme"}), url
        if not p.netloc:
            return set(), url
        host = ascii_host(p.hostname or "")
        if not host:
            return {"malformed"}, url
    except (ValueError, UnicodeError):
        return {"malformed"}, url
    kinds = {"credentials"} if "@" in p.netloc else set()
    if host_matches(host, deny):
        kinds.add("denied")
    if host_matches(host, allow):
        return kinds, url
    kinds.add("unlisted")
    if _is_ip(host):
        kinds.add("ip")
    elif _lookalike(host, allow):
        kinds.add("lookalike")
    if p.query or p.fragment:
        kinds.add("query")
    if m := _SHOWN.search(re.sub(r"!\[[^\]]*\]\([^)]*\)", "", shown)):  # an image in the link text shows no address
        text_host = re.sub(r"(?i)^(?:https?://)?", "", m[0].strip()).split("@")[-1].split(":")[0]
        try:
            a, b = ascii_host(text_host).removeprefix("www."), host.removeprefix("www.")
            if a != b and not a.endswith("." + b) and not b.endswith("." + a):
                kinds.add("mismatch")
        except UnicodeError:
            kinds.add("mismatch")
    return kinds, p._replace(query="", fragment="").geturl()


def _brackets(text: str) -> dict[int, int]:
    stack, close = [], {}
    for m in re.finditer(r"\\.|[\[\]]", text, re.S):
        if m[0] == "[":
            stack.append(m.start())
        elif m[0] == "]" and stack:
            close[stack.pop()] = m.start()
    return close


def _quoted_tags(text: str):
    """Yield (start, end, tag, attrs) for each start tag, the way a browser tokenizer reads it: quotes may hold >, values are
    unescaped. One pass; the position only moves forward. A tag still open at the end of the text is dropped, as browsers do."""
    pos, n = 0, len(text)
    while (pos := text.find("<", pos)) != -1:
        if text.startswith("<!--", pos):
            if text.startswith(("<!-->", "<!--->"), pos):  # HTML5: an empty comment that closes at once
                pos += 5 if text[pos + 4] == ">" else 6
                continue
            end = _COMMENT_END.search(text, pos + 4)  # --> or --!>
            pos = n if end is None else end.end()
            continue
        nxt = text[pos + 1:pos + 2]
        if not nxt.isalpha():
            if nxt in ("/", "!", "?"):
                end = text.find(">", pos)
                pos = n if end == -1 else end + 1
            else:
                pos += 1
            continue
        start = pos
        name = _TAG_NAME.match(text, pos + 1)
        tag, pos = name[0].lower(), name.end()
        attrs, closed = [], False
        while pos < n:
            pos = _SPACE.match(text, pos).end()
            if pos >= n:
                break
            if text[pos] == ">":
                closed = True
                pos += 1
                break
            m = _ATTR_NAME.match(text, pos + 1 if text[pos] == "=" else pos)
            key, pos = text[pos:m.end()].lower(), m.end()
            pos = _WS.match(text, pos).end()
            value = ""
            if pos < n and text[pos] == "=":
                pos = _WS.match(text, pos + 1).end()
                if pos < n and text[pos] in "\"'":
                    end = text.find(text[pos], pos + 1)
                    if end == -1:
                        pos = n
                        break
                    value, pos = text[pos + 1:end], end + 1
                else:
                    m = _UNQUOTED.match(text, pos)
                    value, pos = m[0], m.end()
            attrs.append((key, html.unescape(value)))
        if not closed:
            return
        yield start, pos, tag, attrs
        if tag == "style":
            m = _STYLE_END.search(text, pos)
            css_end = m.start() if m else n
            yield pos, css_end, "#css", [("style", text[pos:css_end])]
            pos = css_end


def links(text: str, allow: list[str], deny: list[str]) -> list[tuple[int, int, set[str], str]]:
    """(start, end, kinds, replacement that only drops the query) for Markdown links, HTML links and plain addresses."""
    found, taken = [], []
    for i, j in _brackets(text).items():
        if text.startswith("(", j + 1):
            d = _DEST.match(text, j + 2)
            tail = _TAIL.match(text, d.end())
            end, shown = tail.end() if tail else d.end(), text[i + 1:min(j, i + 1000)]  # bounded: nested brackets must not cost n*n
            kinds, bare = _judge_link(d[1] if d[1] is not None else d[2], shown, allow, deny)
            found.append((i, end, kinds, f"[{shown}]({bare})" if j < i + 1000 else REMOVED_LINK))
            taken.append((i, end))
    # The third reading opens comments: a <!-- in a code span is text, and what follows it is a real tag.
    for reader, view in ((_quoted_tags, text), (loose_tags, text), (loose_tags, text.replace("<!--", "    "))):
        for start, end, tag, attrs in reader(view):
            for name, value in attrs:
                if name in ("href", "action", "formaction", "xlink:href"):
                    close = text.find("<", end)
                    shown = text[end:close if close != -1 else end + 300] if tag == "a" else ""
                    kinds, bare = _judge_link(value, shown, allow, deny)
                    found.append((start, end, kinds, f'<{tag} {name}="{html.escape(bare)}">'))
                    taken.append((start, end))
    taken.sort()
    rest, last = [], 0
    for a, b in taken:  # blank what was already read, keep the positions
        a = max(a, last)
        rest += [text[last:a], " " * max(0, b - a)]
        last = max(last, b)
    plain = "".join(rest) + text[last:]
    for m in _BARE.finditer(plain):
        url = m[0].rstrip(".,:;!?*_)]}'\"")
        url = re.sub(r"^((?:[a-zA-Z]+:[/\\]+)?[\w.-]+?\.[a-zA-Z]{2,24})[\u4e00-\u9fff].*", r"\1", url, flags=re.S)  # Chinese text right after the address
        kinds, bare = _judge_link(url, "", allow, deny)
        found.append((m.start(), m.start() + len(url), kinds, bare))
    for m in _NAKED_NAME.finditer(re.sub(_BARE, lambda m: " " * len(m[0]), plain)):  # a host without https://: some renderers link it
        kinds = _judge_link("http://" + m[0], "", allow, deny)[0] & {"denied", "lookalike"}
        found.append((m.start(), m.end(), kinds, m[0]))
    return list({f[:2]: f for f in found if f[2]}.values())  # the HTML readers find the same tag
