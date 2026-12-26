"""K01 a supplier has an incident: which assets depend on it, by the supplier and the sub-processors on their cards.

A card that does not answer is unknown. Only a card that answers both questions, and is built on nothing unknown, is listed as "does not name it"."""
from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable
from difflib import SequenceMatcher

from inspection_runtime.data_types import printable
from . import asset_intake, training_data

# The form of a company at the end of its name says nothing about which company it is
FORMS = {"inc", "incorporated", "ltd", "limited", "llc", "llp", "lp", "corp", "corporation", "co", "company", "gmbh", "ag", "sa", "sas", "sarl", "srl", "bv", "nv", "ab", "oy", "plc", "pbc", "pte", "pty", "kk"}
FORM_ZH = re.compile(r"(?:股份|责任)?(?:有限)?(?:责任)?公司$")
# Words that people write into a field when they do not know. For "none", the card has the empty list
NO_ANSWER = {"", "不知道", "未知", "不详", "待定", "待补充", "待确认", "无", "没有", "unknown", "tbd", "todo", "na", "none", "null"}
RANK = {"affected": 3, "similar": 2, "unknown": 1, "not_named": 0}
TITLES = {"affected": "受影响", "similar": "名称相近，请人核对是不是同一家", "unknown": "不知道，请人确认", "not_named": "卡片填写完整，没有写到这个供应商"}


def words(name: str) -> list[str]:
    """The name without case, width, accents, punctuation, invisible characters and the form of the company."""
    text = "".join(c for c in unicodedata.normalize("NFKD", name) if unicodedata.category(c) not in ("Mn", "Cf")).casefold()
    out = re.findall(r"[^\W_]+", text.replace(".", ""))  # L.L.C. is one word
    while len(out) > 1 and out[-1] in FORMS:
        out.pop()
    if out:
        out[-1] = FORM_ZH.sub("", out[-1]) or out[-1]
    return out


def compare(a: str, b: str) -> str:
    """same | similar | "". Similar is a question for a person: a subsidiary, a product of the supplier, or a slip of the pen."""
    x, y = words(a), words(b)
    one, two = sorted(("".join(x), "".join(y)), key=len)
    if not one:
        return ""
    if one == two:
        return "same"
    inside = one in two and len(one) >= (3 if one.isascii() else 2)  # "ai" is a part of too many names
    return "similar" if inside or set(x) <= set(y) or set(y) <= set(x) or SequenceMatcher(None, one, two).ratio() >= 0.8 else ""


def _names(value: object) -> list[str] | None:
    """The names in a field. None: at least one of them is no answer."""
    items = value if isinstance(value, list) else [value]
    return items if all(isinstance(x, str) and "".join(words(x)) not in NO_ANSWER for x in items) else None


def _own(card: dict, asked: Iterable[str]) -> tuple[str, list[str]]:
    result, why = "not_named", []

    def note(level: str, text: str) -> None:
        nonlocal result
        why.append(text)
        result = max(result, level, key=RANK.get)
    for key, label in (("supplier", "供应商"), ("sub_processors", "子处理者")):
        value = card.get(key)
        # What can be read counts, also beside an entry that cannot
        for name in (x for x in (value if isinstance(value, list) else [value]) if isinstance(x, str)):
            found = {compare(name, q) for q in asked}
            if found & {"same", "similar"}:
                note("affected" if "same" in found else "similar", f"{label} {printable(name, 100)}")
        names = _names(value)
        if names is None or key == "supplier" and not names:
            note("unknown", f"{label}没有填写或看不懂（{key}）")
    return result, why


def _sources(card: dict) -> list[object]:
    src = card.get("derived_from") or []
    return [*(src if isinstance(src, list) else [src]), *(name for name, _ in training_data.named(card))]


def impact(asked: Iterable[str], assets: list[dict]) -> list[dict]:
    """Every asset with its result and the reasons. An asset takes over the worst result of what it is built on. `asked`: the names of one supplier."""
    asked = list(asked)
    if not asked or not all(words(q) for q in asked):
        raise asset_intake.AssetError("供应商名称中没有可以比较的文字")
    out, ids = {}, {}
    for a in assets:
        result, why = _own(a["card"], asked)
        out[a["id"]] = {**{k: a[k] for k in ("id", "name", "type", "level", "state")}, "owner": (a["card"].get("owners") or {}).get("business"),
                        "supplier": a["card"].get("supplier"), "result": result, "reasons": why}
        ids.setdefault(a["name"], set()).add(a["id"])
    above = {}
    for a in assets:
        above[a["id"]] = set()
        for x in _sources(a["card"]):
            found = ({x} if x in out else ids.get(x, set())) if isinstance(x, str) else set()
            above[a["id"]] |= found
            if not found:
                r = out[a["id"]]
                r["reasons"].append(f"来源 {printable(str(x), 100) or '（看不懂）'} 没有登记")
                r["result"] = max(r["result"], "unknown", key=RANK.get)
    changed = True
    while changed:  # a result only gets worse, so this ends also when two cards name each other
        changed = False
        for aid, r in out.items():
            for up in above[aid]:
                if RANK[out[up]["result"]] > RANK[r["result"]]:
                    r["result"], changed = out[up]["result"], True
                    r["reasons"].append(f"来源 {up}：{TITLES[r['result']]}")
    return sorted(out.values(), key=lambda r: (-RANK[r["result"]], r["id"]))


def arguments(p) -> None:
    p.add_argument("supplier", nargs="+", help="供应商的名称；同一家有几个名称时都写上，例如中文名和英文名")

    def run(a) -> int:
        found = impact(a.supplier, asset_intake.listing())
        if not found:
            print("没有登记任何资产，不能判断影响范围")
            return 1
        for result, title in TITLES.items():
            if part := [r for r in found if r["result"] == result]:
                print(f"{title}：{len(part)} 个")
            for r in part:
                why = "；".join(r["reasons"]) or f"供应商 {printable(str(r['supplier']), 100)}"
                print(f"  {r['id']:<14}{r['level']:<4}{r['state']:<10}{printable(r['name'], 100)}  责任人 {printable(str(r['owner']), 60)}  {why}")
        if found[-1]["result"] == "not_named":
            print("“没有写到”不等于没有受影响：卡片由申报人填写，供应商也可能另有名称")
        return int(found[0]["result"] != "not_named")
    p.set_defaults(fn=run)
