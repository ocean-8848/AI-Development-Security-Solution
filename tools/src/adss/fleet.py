"""K02 Offline inventory for one authorised, pseudonymous snapshot batch."""
import json
import sys
from collections import defaultdict
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

Label = Annotated[str, Field(pattern=r'^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$')]
Key = Annotated[str, Field(pattern=r'^(mcp|skill|client|endpoint):[A-Za-z0-9][A-Za-z0-9._-]{0,95}@[A-Za-z0-9][A-Za-z0-9._-]{0,95}$')]


class Record(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True, frozen=True)


class Check(Record):
    rule: Label
    severity: Literal['CRITICAL','HIGH','MEDIUM','LOW']
    control: Annotated[str, Field(pattern=r'^(?:[A-Z]{3}-[0-9]{2}(?:,[A-Z]{3}-[0-9]{2})*)?$')]


class Asset(Record):
    checks: dict[Literal['K13','K29','K30','K31'], list[Check]] = Field(default_factory=dict)
    controls: list[Label] = Field(default_factory=list)
    client: Label
    kind: Literal['client', 'mcp', 'skill', 'endpoint']
    name: Label
    version: Label
    source: Literal['desktop','cli','trace','import','local','config'] = 'import'
    scan: Literal['PASS','REVIEW','REJECT','UNSCANNED'] = 'UNSCANNED'
    rules: list[Label] = Field(default_factory=list)


class Snapshot(Record):
    device: Label
    user: Label | None = None
    coverage: Literal['complete', 'partial', 'unsupported']
    assets: list[Asset]


class Batch(Record):
    expected: list[Label] = Field(min_length=1)
    snapshots: list[Snapshot]
    approved: list[Key] = Field(default_factory=list)
    denied: list[Key] = Field(default_factory=list)


def needs_review(row):
    return (any(row.get('checks', {}).values()) or row['status'] != 'approved' or
            (row['key'].startswith(('mcp:', 'skill:')) and row.get('scan') != 'PASS'))


def inventory(raw: dict) -> dict:
    batch = Batch.model_validate(raw)
    approved, denied = set(batch.approved), set(batch.denied)
    devices = dict.fromkeys(batch.expected, 'missing')
    if len(devices) != len(batch.expected) or approved & denied:
        raise ValueError('ambiguous scope or policy')
    index = defaultdict(set)
    rows = []
    for snap in batch.snapshots:
        if devices.get(snap.device) != 'missing' or (snap.coverage == 'unsupported' and snap.assets):
            raise ValueError('invalid device snapshot')
        devices[snap.device] = snap.coverage
        for encoded in dict.fromkeys(a.model_dump_json() for a in snap.assets):
            asset = Asset.model_validate_json(encoded)
            key = f'{asset.kind}:{asset.name}@{asset.version}'
            index[key].add(snap.device)
            status = 'denied' if key in denied else 'approved' if key in approved else 'review'
            if status == 'approved' and (asset.version == 'unknown' or asset.source == 'trace'):
                status = 'review'
            rows.append(dict(device=snap.device, user=snap.user, client=asset.client, key=key, status=status,
                             source=asset.source, scan=asset.scan, rules=asset.rules, controls=asset.controls,
                             checks=asset.model_dump()['checks']))
    return dict(devices=devices, observations=rows,
                impact={k: sorted(v) for k, v in index.items()},
                unknown=[d for d, state in devices.items() if state != 'complete'])


def run(args) -> int:
    try:
        with args.batch.open('rb') as stream:
            raw = stream.read(8_388_609)
        if len(raw) > 8_388_608:
            raise ValueError('oversize')
        data = json.loads(raw)
        if args.check_result:
            from .fleet_risk import attach
            attach(data, args.check_result)
        result = inventory(data)
        if args.observed:
            from .fleet_history import save
            result["batch"] = save(data, args.observed)
    except (OSError, ValueError, OverflowError, RecursionError, KeyError, TypeError, AttributeError):
        print('批次无效：请检查文件大小、字段、设备范围和策略冲突。', file=sys.stderr)
        return 3
    print(json.dumps(result, indent=2))
    return int(bool(result['unknown']) or any(needs_review(r) for r in result['observations']))
