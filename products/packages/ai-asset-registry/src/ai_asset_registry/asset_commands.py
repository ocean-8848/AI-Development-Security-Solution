"""K01 commands of `ai-asset-registry`: the intake, and the questions that are asked about the whole registry."""
from __future__ import annotations

from pathlib import Path

from human_approval import reviewers
from inspection_runtime import config_files
from inspection_runtime.data_types import printable
from . import asset_intake, public_exposure, supplier_impact


def _update(a) -> int:
    fields, old = config_files.mapping(a.fields), asset_intake.get(a.id)
    if bad := [str(k) for k in fields if not isinstance(k, str) or k in ("aid", "by")]:  # these are names of arguments, not of fields of a card
        raise asset_intake.AssetError(f"卡片没有这个字段：{printable('、'.join(bad), 100)}")
    reviewers.login(a.by)
    with config_files.naming(a.fields):
        asset_intake.change(old["id"], a.by, **fields)
    new = asset_intake.get(old["id"])
    print(f"{new['id']}  {new['level']}  {new['state']}" + ("：需要批准后才有效" if new["state"] == "review" else ""))
    return 0


def arguments(p) -> None:
    s = asset_intake.arguments(p)
    x = s.add_parser("update", help="用 YAML 文件中的字段更新卡片，没有写的字段不变；有实质变化时回到评审")
    x.add_argument("id")
    x.add_argument("fields", type=Path, help="只写要增加或改变的字段")
    x.add_argument("--by", required=True, help="申报人，本人在终端登录")
    x.set_defaults(fn=_update)
    supplier_impact.arguments(s.add_parser("supplier-impact", help="供应商出事时，列出受影响、相近、不知道和没有写到的资产"))
    public_exposure.arguments(s.add_parser("public-services", help="把外部扫描的结果与资产登记比较"))
