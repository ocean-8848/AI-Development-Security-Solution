"""K13 the entry points of the coding agents that do not read the managed policy of the computer. A baseline that is on every computer says nothing about them."""
from __future__ import annotations

from datetime import date
from pathlib import Path

from inspection_runtime import config_files

FILE = Path(__file__).parents[1] / "resources/policy_entry_points.yaml"
SAYS = {"no": "不读这台电脑上的托管策略", "unstated": "读不读这台电脑上的托管策略，文档没有写明"}


@config_files.named
def table(path: Path = FILE) -> list[dict]:
    rows = config_files.mapping(path)["entry_points"]
    for r in rows:
        where = f"{r.get('client')} / {r.get('entry')}"
        if r["reads"] not in ("yes", *SAYS):
            raise ValueError(f"{where}：reads 只能写 yes、no 或 unstated，并加引号")
        if not all(isinstance(r.get(k), str) and r[k] for k in ("client", "entry", "source", *(("instead",) if r["reads"] != "yes" else ()))) or not isinstance(r.get("read_on"), date):
            raise ValueError(f"{where}：要写 client、entry、source（官方页面）和 read_on（日期）；不读策略的入口还要写 instead")
    return rows


def notes() -> list[str]:
    return [f"{r['client']} 的{r['entry']}：{SAYS[r['reads']]}。{r['instead']}（{r['source']}，{r['read_on']} 读）" for r in table() if r["reads"] != "yes"]
