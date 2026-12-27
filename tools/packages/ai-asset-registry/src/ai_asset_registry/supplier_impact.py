"""K01 a supplier has an incident: which assets depend on it, by the supplier, the sub-processors and the names on their cards.

A card that does not answer is unknown. Only a card that answers both questions, and is built on nothing unknown, is listed as "does not name it"."""
from __future__ import annotations

from collections.abc import Iterable

from inspection_runtime.data_types import printable
from . import asset_intake, training_data
from .name_comparison import LONGEST, compare, names_nobody, words

FIELDS = (("supplier", "供应商"), ("sub_processors", "子处理者"))
MOST = 1000  # entries of one list that are compared; no real card has so many
RANK = {"affected": 3, "similar": 2, "unknown": 1, "not_named": 0}
TITLES = {"affected": "受影响", "similar": "名称相近，请人核对是不是同一家", "unknown": "不知道，请人确认", "not_named": "卡片填写完整，没有写到这个供应商"}


def _names(value: object) -> list[str] | None:
    """The names in a field. None: at least one of them is no answer."""
    items = value if isinstance(value, list) else [value]
    return None if any(map(names_nobody, items)) else items


def _shown(r: dict) -> str:
    """What was compared, for a reader who knows a name that the program does not."""
    return "；".join(f"{label} {'、'.join(printable(x, 100) for x in _names(r[key]) or []) or '无'}" for key, label in FIELDS)


def _own(a: dict, asked: Iterable[str]) -> tuple[str, list[str]]:
    card, result, why = a["card"], "not_named", []

    def note(level: str, text: str) -> None:
        nonlocal result
        why.append(text)
        result = max(result, level, key=RANK.get)
    for key, label in FIELDS:
        value = card.get(key)
        # What can be read counts, also beside an entry that cannot
        entries = value if isinstance(value, list) else [value]
        if len(entries) > MOST:
            note("unknown", f"{label}超过 {MOST} 项，只比较了前 {MOST} 项（{key}）")
        for name in (x for x in entries[:MOST] if isinstance(x, str)):
            found = {compare(name, q) for q in asked}
            if found & {"same", "similar"}:
                note("affected" if "same" in found else "similar", f"{label} {printable(name, 100)}")
        names = _names(value)
        if names is None or key == "supplier" and not names:
            note("unknown", f"{label}没有填写或看不懂（{key}）")
    # A service bought from a reseller names its maker only here. That is no statement about the supplier, so a person decides
    texts = [("资产名称", a["name"])]
    if a["type"] == "dataset":
        source = card.get("source")
        # Only one plain text answers the question. Another form is unknown, and what can be read in a list still counts
        if names_nobody(source):
            note("unknown", "来源没有填写或看不懂（source）")
        texts += [("来源", x) for x in (source[:MOST] if isinstance(source, list) else [source])]
    for label, text in texts:
        if isinstance(text, str) and any(compare(text, q) for q in asked):
            # A long description is similar to every name, so the reader is told that this is no hit
            long = f"（超过 {LONGEST} 个字符，程序没有比较）" if len("".join(words(text))) > LONGEST else ""
            note("similar", f"{label} {printable(text, 100)}{long}")
    return result, why


def impact(asked: Iterable[str], assets: list[dict]) -> list[dict]:
    """Every asset with its result and the reasons. An asset takes over the worst result of what it is built on. `asked`: the names of one supplier."""
    asked = list(asked)
    if not asked or not all(words(q) for q in asked):
        raise asset_intake.AssetError("供应商名称中没有可以比较的文字")
    out, ids = {}, {}
    for a in assets:
        result, why = _own(a, asked)
        out[a["id"]] = {**{k: a[k] for k in ("id", "name", "type", "level", "state")}, "owner": (a["card"].get("owners") or {}).get("business"),
                        **{k: a["card"].get(k) for k, _ in FIELDS}, "result": result, "reasons": why}
        ids.setdefault(a["name"], set()).add(a["id"])
    above = {}
    for a in assets:
        above[a["id"]] = set()
        for x in [*training_data.sources(a["card"]), *(name for name, _ in training_data.named(a["card"]))]:
            found = {x} if x in out else ids.get(x, set())
            above[a["id"]] |= found
            if not found:
                r = out[a["id"]]
                r["reasons"].append(f"来源 {printable(x, 100) or '（看不懂）'} 没有登记")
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
                why = "；".join(r["reasons"]) or _shown(r)
                print(f"  {r['id']:<14}{r['level']:<4}{r['state']:<10}{printable(r['name'], 100)}  责任人 {printable(str(r['owner']), 60)}  {why}")
        if found[-1]["result"] == "not_named":
            print("“没有写到”不等于没有受影响：卡片由申报人填写，供应商也可能另有名称。请看列出的名称中有没有同一家")
        return int(found[0]["result"] != "not_named")
    p.set_defaults(fn=run)
