"""K02 Offline inventory for one authorised, pseudonymous snapshot batch."""
import re
from collections import defaultdict
from typing import Annotated, Any, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, ValidationError

from inspection_runtime.state_store import timestamp

_NAME = r'(?:[a-z]{2,10}:)?(?:@?[A-Za-z0-9][A-Za-z0-9._-]{0,95}/)?[A-Za-z0-9][A-Za-z0-9._-]{0,95}'  # docs, npm:@scope/pkg, marketplace/plugin
_VERSION = r'[A-Za-z0-9][A-Za-z0-9._+-]{0,95}'
KINDS = ('client', 'mcp', 'skill', 'endpoint', 'plugin', 'extension', 'package')
CODE = ('mcp', 'skill', 'plugin', 'extension', 'package')  # something that runs or steers an agent, so K03 has to check it
Label = Annotated[str, Field(pattern=r'^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$')]
Name = Annotated[str, Field(pattern=f'^{_NAME}$')]
Version = Annotated[str, Field(pattern=f'^{_VERSION}$')]
Key = Annotated[str, Field(pattern=f"^(?:{'|'.join(KINDS)}):{_NAME}@{_VERSION}$")]
FLEET_TABLES = ('ai_tools', 'chrome_extensions', 'vscode_extensions')
Moment = Annotated[str, AfterValidator(lambda text: text and (timestamp(text), text)[1])]  # "": nobody knows when
PRIORITY = {'CRITICAL': 'P0', 'HIGH': 'P1', 'MEDIUM': 'P2', 'LOW': 'P3'}
_CONTROL = {'client': 'USE-01', 'endpoint': 'CLD-38', 'mcp': 'AGT-04'}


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
    kind: Literal['client', 'mcp', 'skill', 'endpoint', 'plugin', 'extension', 'package']
    name: Name  # with the version: what it is. The same on every computer
    version: Version
    config: Label | None = None  # a digest of how it is set up on this computer. Not a part of the identifier
    source: Literal['desktop','cli','trace','import','local','config','fleet'] = 'import'
    scan: Literal['PASS','REVIEW','REJECT','UNSCANNED'] = 'UNSCANNED'
    rules: list[Label] = Field(default_factory=list)
    fleet: dict[Literal['ai_tools', 'chrome_extensions', 'vscode_extensions'], Moment] = Field(default_factory=dict)  # which tables of Fleet have it, and from when


class Problem(Record):
    """One item that the collection could not read. The rest of the computer still counts."""
    client: Label
    kind: Label
    item: Name
    reason: Label


class Snapshot(Record):
    device: Label
    user: Label | None = None
    coverage: Literal['complete', 'partial', 'unsupported']
    assets: list[Any]  # checked one by one, so that one invalid item does not drop the computer
    problems: list[Problem] = Field(default_factory=list)
    fleet: dict[Literal['ai_tools', 'chrome_extensions', 'vscode_extensions'], Moment] = Field(default_factory=dict)  # which tables Fleet has a result of, and from when


class Batch(Record):
    expected: list[Label] = Field(min_length=1)
    snapshots: list[Snapshot]
    retired: list[Label] = Field(default_factory=list)  # computers that left the scope since the last batch
    approved: list[Key] = Field(default_factory=list)
    denied: list[Key] = Field(default_factory=list)


def fields_of(e: ValidationError) -> str:
    """Which fields are wrong, without the value and without the name of a field that we do not know: both can hold private text."""
    names = {str(x['loc'][0]) if x['loc'] and x['loc'][0] in Asset.model_fields else '多余的字段' for x in e.errors(include_input=False, include_url=False)}
    return '、'.join(sorted(names))


def needs_review(row):
    return (any(row.get('checks', {}).values()) or row['status'] != 'approved' or
            (row['key'].split(':')[0] in CODE and row.get('scan') != 'PASS'))


def signals(row):
    """(source, rule, priority, control) for each reason to look at this item."""
    if row['status'] != 'approved':
        yield 'policy', row['status'], 'P1' if row['status'] == 'denied' else 'P3', _CONTROL.get(row['key'].split(':')[0], 'SCM-03')
    if row['key'].split(':')[0] in CODE and row.get('scan') != 'PASS':
        scan = row.get('scan', 'UNSCANNED')
        yield 'K03', scan, 'P1' if scan == 'REJECT' else 'P2', ','.join(row.get('controls', []))
    for module, findings in row.get('checks', {}).items():
        for finding in findings:
            yield module, finding['rule'], PRIORITY[finding['severity']], finding['control']


def inventory(raw: dict) -> dict:
    batch = Batch.model_validate(raw)
    approved, denied = set(batch.approved), set(batch.denied)
    devices = dict.fromkeys(batch.expected, 'missing')
    if len(devices) != len(batch.expected) or approved & denied:
        raise ValueError('ambiguous scope or policy')
    if devices.keys() & set(batch.retired):
        raise ValueError('a retired device is still expected')
    index = defaultdict(set)
    rows, problems = [], []
    for snap in batch.snapshots:
        if devices.get(snap.device) != 'missing' or (snap.coverage == 'unsupported' and snap.assets):
            raise ValueError('invalid device snapshot')
        assets, wrong = {}, [dict(p.model_dump(), device=snap.device) for p in snap.problems]
        for i, item in enumerate(snap.assets, 1):
            try:
                a = Asset.model_validate(item)
                assets[a.model_dump_json()] = a
            except ValidationError as e:
                wrong.append(dict(device=snap.device, client='', kind='', item=f'第 {i} 项', reason=f'字段不对：{fields_of(e)}'))
        problems += wrong
        # A table of Fleet without an answer takes nothing from what the snapshot itself has read: fleetdm_sightings.absent() asks for each table
        wrong = [p for p in wrong if (p['client'], p['kind']) != ('Fleet', 'table')]
        devices[snap.device] = 'partial' if wrong and snap.coverage == 'complete' else snap.coverage
        for asset in assets.values():
            key = f'{asset.kind}:{asset.name}@{asset.version}'
            index[key].add(snap.device)
            status = 'denied' if key in denied else 'approved' if key in approved else 'review'
            if status == 'approved' and (asset.version in ('unknown', 'unpinned') or asset.source == 'trace'):
                status = 'review'
            rows.append(dict(device=snap.device, user=snap.user, client=asset.client, key=key, status=status,
                             source=asset.source, scan=asset.scan, rules=asset.rules, controls=asset.controls,
                             checks=asset.model_dump()['checks'], config=asset.config, **({'fleet': asset.fleet} if asset.fleet else {})))
    return dict(devices=devices, observations=rows,
                impact={k: sorted(v) for k, v in index.items()}, problems=problems,
                unknown=[d for d, state in devices.items() if state != 'complete'],
                **({'fleet': fleet} if (fleet := {s.device: s.fleet for s in batch.snapshots if s.fleet}) else {}))


def label(text: str, digest: str) -> str:
    """A name for the inventory. One that does not fit, such as a name with spaces, becomes a digest: the item stays visible."""
    return text if re.fullmatch(_NAME, text) else f'unnamed-{digest[:8]}'


def version_label(text: str) -> str:
    return text if re.fullmatch(_VERSION, text) else 'unknown'
