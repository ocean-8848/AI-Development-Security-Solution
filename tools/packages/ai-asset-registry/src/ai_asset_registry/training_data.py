"""K01 data sets on the asset card, and the training data that a model names. Nothing here reads the store: asset_intake.py asks before an approval."""
from __future__ import annotations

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


def find(name: str, assets: list[dict]) -> list[dict]:
    """Names are not unique in the registry. More than one data set means that nobody can tell which one is meant."""
    sets = [a for a in assets if a["type"] == "dataset"]
    return [a for a in sets if a["id"] == name] or [a for a in sets if a["name"] == name]


def training_gaps(card: dict, assets: list[dict], validity: Callable) -> list[str]:
    """Why a model that names this training data cannot be approved now."""
    out, ids = [], set()
    for name, content in named(card):
        if not name:
            out.append("training_data 中有一项看不懂，写成 {dataset: 名称或编号, digest: sha256:…}")
            continue
        found, label = find(name, assets), printable(name, 100)
        if len(found) != 1:
            out.append(f"{label} 没有登记为数据集" if not found else f"有两个以上的数据集叫 {label}，请改写编号")
            continue
        a = found[0]
        ids.add(a["id"])
        if not (v := validity(a["id"], "dataset")).ok:
            out.append(f"{label}：{v.text}")
        elif not digest(content):
            out.append(f"{label} 没有写训练时的内容摘要（digest），不能判断数据有没有变化")
        elif digest(content) != digest(a["card"].get("digest")):
            out.append(f"{label} 的内容在训练后已经变化：批准的是 {digest(a['card'].get('digest'))[:12]}…，模型写的是 {digest(content)[:12]}…")
    if card.get("type") == "model":  # the older field for sources would otherwise be the way around these questions
        src = card.get("derived_from") or []
        for name in map(str, src if isinstance(src, list) else [src]):
            if {a["id"] for a in find(name, assets)} - ids:
                out.append(f"来源 {printable(name, 100)} 是数据集，但没有写进 training_data")
    return [f"训练数据：{x}（MDL-07）" for x in out]


def _sources(card: dict) -> list[object]:
    src = card.get("derived_from") or []
    return [*(src if isinstance(src, list) else [src]), *(name for name, _ in named(card))]


def source_gaps(a: dict, assets: list[dict], validity: Callable) -> list[str]:
    """Data sets behind the sources of this asset, at any distance, that may not be used now. training_gaps() judges those that the card names itself."""
    out, seen, todo = [], {a["id"]}, _sources(a["card"])
    direct = {x["id"] for name, _ in named(a["card"]) for x in find(name, assets)}
    while todo:
        name = todo.pop()
        for x in [x for x in assets if x["id"] == name] or [x for x in assets if x["name"] == name]:
            if x["id"] in seen:
                continue
            seen.add(x["id"])
            todo += _sources(x["card"])
            if x["type"] == "dataset" and x["id"] not in direct and not (v := validity(x["id"])).ok:
                out.append(f"来源中的数据集不能使用：{v.text}（MDL-07）")
    return out


def lines(card: dict) -> list[str]:
    """What an approver has to see."""
    if card.get("type") == "dataset":
        return [f"{name}：{printable(str(card.get(key) or '没有填写'), 400)}" for key, name in (*ANSWERS, ("right_until", "使用权截止"), ("digest", "内容摘要"))]
    if "training_data" in card:
        return ["训练数据：" + ("、".join(printable(name, 100) or "看不懂的一项" for name, _ in named(card)) or "申报为没有")]
    return ["训练数据：没有填写，程序没有核对数据的来源和批准"] if card.get("type") == "model" else []
