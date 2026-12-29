"""K01 names that people typed: is it the same name, a question for a person, or no answer at all."""
from __future__ import annotations

import re
import unicodedata
from difflib import SequenceMatcher

# The form of a company at the end of its name says nothing about which company it is
FORMS = {"inc", "incorporated", "ltd", "limited", "llc", "llp", "lp", "corp", "corporation", "co", "company", "gmbh", "ag", "sa", "sas", "sarl", "srl", "bv", "nv", "ab", "oy", "plc", "pbc", "pte", "pty", "kk"}
FORM_ZH = re.compile(r"(?:股份|责任)?(?:有限)?(?:责任)?公司$")
# Words that people write into a field when they do not know. No such list is complete, so the reports also show what was written
NO_ANSWER = {"", "不知道", "不清楚", "不确定", "未知", "不详", "待定", "待补充", "待确认", "待核实", "无", "没有", "见合同", "详见合同", "第三方", "第三方供应商", "供应商", "多家",
             "保密", "同上", "其他", "其它", "无供应商", "无子处理者", "ditto", "confidential", "nil",
             "unknown", "unclear", "notsure", "tbd", "tbc", "todo", "na", "none", "null", "seecontract", "thirdparty", "thirdparties", "3rdparty", "vendor", "supplier", "various"}
# A sentence that says "not yet", in its usual forms. Only whole texts: 未来科技, 待办系统 and Tobermory are names
_DONE = "(?:确认|确定|核实|核对|补充|填写|填|提供|登记|说明|写明|明确|定|知|查明|查|审核|披露|公开)"
NOT_YET = re.compile(rf"(?:目前|暂时?|尚|还)?(?:未{_DONE}|(?:没有?|无)(?:{_DONE}|供应商|子处理者|信息|资料)?|不(?:确定|清楚|知道|明确|明|详))|(?:目前|暂|尚|还)?待.{{0,8}}{_DONE}|不(?:适用|便透露|便提供|公开)"
                     r"|pending.*|tobe(?:confirmed|determined|defined|decided|announced|added|provided|filled).*|not(?:yet)?(?:applicable|known|sure|available|provided|specified|disclosed|defined|decided|confirmed)")
LONGEST = 300  # the comparison is quadratic
ELSEWHERE = re.compile(r"(?:详?见|参见|参考|see).*(?:合同|协议|附件|清单|contract|agreement|annex).*")  # the name is in another document


def words(name: str) -> list[str]:
    """The name without case, width, accents, punctuation, invisible characters and the form of the company."""
    text = "".join(c for c in unicodedata.normalize("NFKD", name) if unicodedata.category(c) not in ("Mn", "Cf")).casefold()
    out = re.findall(r"[^\W_]+", text.replace(".", ""))  # L.L.C. is one word
    while len(out) > 1 and out[-1] in FORMS:
        out.pop()
    if out:
        out[-1] = FORM_ZH.sub("", out[-1]) or out[-1]
    return out


def says_nothing(text: object) -> bool:
    if not isinstance(text, str):
        return True
    said = "".join(words(text))  # "Other Ltd" can be a company, "other" is none
    return said in NO_ANSWER or text.strip().casefold() in ("other", "others") or bool(NOT_YET.fullmatch(said))


def names_nobody(text: object) -> bool:
    return says_nothing(text) or bool(ELSEWHERE.fullmatch("".join(words(text))))


def _script(c: str) -> str:
    """GB 2312 has the simplified characters only, so a Chinese character outside it is a traditional or a rare one."""
    kind = unicodedata.name(c, "").split(" ")[0]
    if kind != "CJK":
        return "latin" if kind == "LATIN" else "lookalike" if kind in ("CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE", "COPTIC") else kind
    try:
        c.encode("gb2312")
        return "simplified"
    except UnicodeEncodeError:
        return "traditional"


def _may_be(p: str, q: str) -> bool:
    """Equal, or a pair that the program cannot tell apart: a traditional beside a simplified character, a Cyrillic or Greek letter beside a Latin one."""
    return p == q or {_script(p), _script(q)} in ({"simplified", "traditional"}, {"latin", "lookalike"})


def _inside(one: str, two: str) -> bool:
    if len(one) < (3 if one.isascii() else 2):  # "ai" is a part of too many names
        return False
    slips = int(not one.isascii() and len(one) >= 3)  # Chinese has no spaces, so a slip inside a longer name is looked for here
    return any(sum(not _may_be(p, q) for p, q in zip(one, two[i:])) <= slips for i in range(len(two) - len(one) + 1))


def _slip(a: str, b: str) -> bool:
    """One character is different, missing or swapped with its neighbour. A ratio does not find this in a name of three or four characters."""
    if max(len(a), len(b)) < (3 if (a + b).isascii() else 2):
        return False
    while a and b and a[0] == b[0]:
        a, b = a[1:], b[1:]
    while a and b and a[-1] == b[-1]:
        a, b = a[:-1], b[:-1]
    return len(a) <= 1 and len(b) <= 1 or len(a) == 2 and a == b[::-1]


def compare(a: str, b: str) -> str:
    """same | similar | "". Similar is a question for a person: a subsidiary, a product of the supplier, or a slip of the pen."""
    x, y = words(a), words(b)
    one, two = sorted(("".join(x), "".join(y)), key=len)
    if not one:
        return ""
    if one == two:
        return "same"
    if len(two) > LONGEST:  # no name of a company, so nobody knows what is written there
        return "similar"
    few, many = sorted((x, y), key=len)
    similar = _slip(one, two) or _inside(one, two) or all(any(w == v or _slip(w, v) for v in many) for w in few) or SequenceMatcher(None, one, two).ratio() >= 0.8
    return "similar" if similar else ""
