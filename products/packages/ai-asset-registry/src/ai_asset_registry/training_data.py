"""K01 data sets on the asset card, and the training data that a model names. Nothing here reads the store: asset_intake.py asks before an approval."""
from __future__ import annotations

import functools
import re
from collections.abc import Callable
from datetime import date

from inspection_runtime.data_types import printable
from .name_comparison import says_nothing

# What an approver of a data set decides about (DAT-02). The sensitivity is max_data_level, as for every other asset
ANSWERS = (("source", "来源"), ("right_to_use", "使用权（许可、合同或处理个人信息的依据）"))
DIGEST = re.compile(r"(?:sha256:)?([0-9a-f]{64})", re.I)


def digest(value: object) -> str:
    """The plain hexadecimal text, so that two ways to write one digest are equal. Empty when it is none."""
    m = DIGEST.fullmatch(value.strip()) if isinstance(value, str) else None
    return m[1].lower() if m else ""


def dataset_gaps(card: dict, day: date) -> list[str]:
    """Why this data set may not be used today. No risk acceptance covers one of them: nobody can sign for a right that nobody has written down."""
    if card.get("type") != "dataset":
        return []
    out = [f"没有写明{name}（{key}）" for key, name in ANSWERS if says_nothing(card.get(key))]
    if "max_data_level" not in card:
        out.append("没有写敏感等级（max_data_level）")
    if not digest(card.get("digest")):
        out.append("没有写内容摘要（digest），或不是 sha256，不能判断数据有没有变化")
    if (until := card.get("right_until")) is not None:
        try:
            if date.fromisoformat(until) < day:
                out.append(f"使用权已于 {until} 到期")
        except (TypeError, ValueError):
            out.append("使用权的截止日期（right_until）看不懂，写成 2027-03-31 这样的日期")
    return [f"数据集{x}（DAT-02）" for x in out]


def named(card: dict) -> list[tuple[str, object]]:
    """(name or number, digest) of every data set that the card names. An empty name: the entry cannot be read."""
    if "training_data" not in card:
        return []
    value = card["training_data"]
    out = []
    for x in value if isinstance(value, list) else [value]:
        name, content = (x.get("dataset"), x.get("digest")) if isinstance(x, dict) else (x, None)
        out.append((name.strip() if isinstance(name, str) else "", content))
    return out


def sources(card: dict) -> list[str]:
    """What the card says that the asset was made from. An empty text: the field, or an entry in it, cannot be read. No field, or an empty one, is no answer."""
    src = card.get("derived_from")
    if src is None:
        return []
    return [x if isinstance(x, str) and x.strip() else "" for x in (src if isinstance(src, list) else [src])]


class Registry:
    """All assets, read once, with what was found out about each of them. An asset is judged once, however many others are built on it, so a caller that asks
    about many assets keeps one of these. It holds the answers of one moment: nobody keeps it over a change.
    `level`: raises when a card claims less than its sources have (DAT-11)."""

    def __init__(self, assets: list[dict], validity: Callable, level: Callable):
        self.assets, self.validity, self._level = assets, functools.cache(validity), level
        self._ids, self._names = {a["id"]: a for a in assets}, {}
        for a in assets:
            self._names.setdefault(a["name"], []).append(a)
        self._above, self._gaps = {}, {}

    def called(self, name: str) -> list[dict]:
        """A number means that asset, also when another one has it as a name. Several assets can have one name; then all of them count."""
        return [self._ids[name]] if name in self._ids else self._names.get(name, [])

    def find(self, name: str) -> list[dict]:
        """The data sets with this name. More than one means that nobody can tell which one is meant."""
        a = self._ids.get(name)
        return [a] if a and a["type"] == "dataset" else [x for x in self._names.get(name, []) if x["type"] == "dataset"]

    def _next(self, a: dict) -> tuple[list[dict], set[str]]:
        """(what this asset is built on directly, the numbers of those that its training_data names)."""
        if a["id"] not in self._above:
            sets = [x for name, _ in named(a["card"]) for x in self.find(name)]
            self._above[a["id"]] = [x for name in sources(a["card"]) for x in self.called(name)] + sets, {x["id"] for x in sets}
        return self._above[a["id"]]

    def chain(self, a: dict) -> list[dict]:
        """This asset and everything that it is built on, at any distance. Cards can name each other in a circle, so each asset comes once."""
        out, seen = [a], {a["id"]}
        for x in out:  # grows while it is read
            for y in self._next(x)[0]:
                if y["id"] not in seen:
                    seen.add(y["id"]), out.append(y)
        return out

    def _own_gaps(self, a: dict) -> list[str]:
        """What the card of this one asset says about its data and cannot be accepted now."""
        if a["id"] not in self._gaps:
            self._gaps[a["id"]] = self._judge(a)
        return self._gaps[a["id"]]

    def _judge(self, a: dict) -> list[str]:
        card, out, ids = a["card"], [], set()
        for name, content in named(card):
            if not name:
                out.append("training_data 中有一项看不懂，写成 {dataset: 名称或编号, digest: sha256:…}")
                continue
            found, label = self.find(name), printable(name, 100)
            if len(found) != 1:
                out.append(f"{label} 没有登记为数据集" if not found else f"有两个以上的数据集叫 {label}，请改写编号")
                continue
            d = found[0]
            ids.add(d["id"])
            if not (v := self.validity(d["id"], "dataset")).ok:
                out.append(f"{label}：{v.text}")
            elif not digest(content):
                out.append(f"{label} 没有写训练时的内容摘要（digest），不能判断数据有没有变化")
            elif digest(content) != digest(d["card"].get("digest")):
                out.append(f"{label} 的内容在训练后已经变化：批准的是 {digest(d['card'].get('digest'))[:12]}…，模型写的是 {digest(content)[:12]}…")
        if a["type"] == "model":  # the older field for sources would otherwise be the way around these questions
            for name in sources(card):
                if any(x["type"] != "model" and x["id"] not in ids for x in self.called(name)):
                    out.append(f"来源 {printable(name, 100)} 不是模型。训练用的内容要登记为数据集，并写进 training_data")
        out = [f"训练数据：{x}（MDL-07）" for x in out]
        try:  # data can get a higher level after the card was written
            names = [*sources(card), *sorted(ids)]
            self._level({**card, "derived_from": names}, [x for name in names for x in self.called(name)])
        except ValueError as e:
            out.append(str(e))
        return out

    def chain_gaps(self, a: dict) -> list[str]:
        """Why this asset cannot be approved now because of data. One rule: every asset that it is built on has to answer the same questions as the asset
        itself, so what stops a model also stops everything made from it."""
        out, line = [], self.chain(a)
        judged = set().union(*(self._next(x)[1] for x in line))
        for x in line:
            above = "" if x is a else f"来源 {x['id']}："
            out += [above + g for g in self._own_gaps(x)]
            # A copy or an extract of data that may not be used
            if above and x["type"] in ("dataset", "kb") and x["id"] not in judged and not (v := self.validity(x["id"])).ok:
                out.append(f"来源中的数据不能使用：{v.text}（MDL-07）")
        return out

    def notes(self, a: dict) -> list[str]:
        """What the program cannot judge about the sources. It stops nothing, but an approver has to see it."""
        out = []
        for x in self.chain(a)[1:]:
            label = f"来源 {x['id']} {printable(x['name'], 100)}"
            if x["type"] == "model" and (missing := [k for k in ("training_data", "derived_from") if x["card"].get(k) is None]):
                out.append(f"{label} 没有填写 {'、'.join(missing)}，程序没有核对它用了什么数据")
            if not (v := self.validity(x["id"])).ok:
                out.append(f"{label} 现在没有有效的批准：{v.text}")
        return out


def lines(card: dict) -> list[str]:
    """What an approver has to see."""
    out = ["来源（derived_from）：" + ("、".join(printable(x, 100) or "看不懂的一项" for x in sources(card)) or "申报为没有")] if card.get("derived_from") is not None else []
    if card.get("type") == "dataset":
        return [f"{name}：{printable(str(card.get(key) or '没有填写'), 400)}" for key, name in (*ANSWERS, ("right_until", "使用权截止"), ("digest", "内容摘要"))] + out
    if card.get("type") == "model" and not out:
        out = ["来源（derived_from）：没有填写。如果是在别的模型上微调的，程序没有核对那个模型的数据"]
    if "training_data" in card:
        return ["训练数据：" + ("、".join(printable(name, 100) or "看不懂的一项" for name, _ in named(card)) or "申报为没有"), *out]
    return (["训练数据：没有填写，程序没有核对数据的来源和批准"] if card.get("type") == "model" else []) + out
