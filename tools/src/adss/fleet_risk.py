"""K02 Fleet risk rollup. Do not persist raw check evidence or infer fixes from missing data."""
import json
import re
from collections import Counter
from pathlib import Path

from .fleet_components import read_text, unique_object
from .fleet_history import SCHEMA
from .store import db

PRIORITY = {'CRITICAL':'P0', 'HIGH':'P1', 'MEDIUM':'P2', 'LOW':'P3'}


def attach(raw, specs):
    for spec in specs:
        target, filename = spec.split('=', 1)
        device, client, key, module = target.split(',')
        result = json.loads(read_text(Path(filename)), object_pairs_hook=unique_object)
        if not isinstance(result, dict) or not isinstance(result.get('findings'), list):
            raise ValueError('invalid findings')
        if module not in ('K13','K29','K30','K31'):
            raise ValueError('invalid source')
        hits = []
        for finding in result['findings']:
            if not isinstance(finding, dict) or finding.get('severity') not in PRIORITY or not finding.get('rule'):
                raise ValueError('invalid finding')
            control = ','.join(re.findall(r'\b[A-Z]{3}-[0-9]{2}\b', str(finding.get('control',''))))
            hits.append(dict(rule=finding['rule'], severity=finding['severity'], control=control))
        worst = min((PRIORITY[h['severity']] for h in hits), default='P3')
        expected = 'reject' if worst <= 'P1' else 'review' if worst == 'P2' else 'pass'
        if result.get('result') != expected:
            raise ValueError('inconsistent result')
        matches = [a for s in raw['snapshots'] if s['device'] == device for a in s['assets']
                   if a['client'] == client and f"{a['kind']}:{a['name']}@{a['version']}" == key]
        if len(matches) != 1 or module in matches[0].get('checks', {}):
            raise ValueError('ambiguous report binding')
        matches[0].setdefault('checks', {})[module] = hits


def signals(row):
    if row['status'] != 'approved':
        control = {'client':'USE-01','endpoint':'CLD-38','skill':'SCM-03','mcp':'AGT-04'}[row['key'].split(':')[0]]
        yield 'policy', row['status'], 'P1' if row['status']=='denied' else 'P3', control
    if row['key'].startswith(('skill:', 'mcp:')) and row.get('scan') != 'PASS':
        scan = row.get('scan', 'UNSCANNED')
        yield 'K03', scan, 'P1' if scan=='REJECT' else 'P2', ','.join(row.get('controls', []))
    for module, findings in row.get('checks', {}).items():
        for finding in findings:
            yield module, finding['rule'], PRIORITY[finding['severity']], finding['control']


def report(selected=None):
    active, seen = {}, set()
    with db(SCHEMA, write=False) as con:
        latest = con.execute('SELECT max(id) FROM fleet_batches').fetchone()[0]
        target = latest if selected is None else selected
        if not target or not latest or not 1 <= target <= latest:
            raise ValueError('没有该批次')
        for batch, payload in con.execute('SELECT id,payload FROM fleet_batches WHERE id<=? ORDER BY id', (target,)):
            data = json.loads(payload)
            observed, current = {}, {}
            for row in data['observations']:
                ref = row['device'], row['client'], row['key']
                observed[ref] = row
                for source, rule, priority, control in signals(row):
                    identity = (*ref, source, rule)
                    trend = '持续' if identity in active else '复发' if identity in seen else '新增'
                    current[identity] = dict(device=ref[0], client=ref[1], asset=ref[2], source=source,
                                             rule=rule, priority=priority, control=control, trend=trend, last_seen=batch)
            gone = []
            for identity in active.keys() - current.keys():
                item = active[identity]
                row = observed.get(identity[:3])
                source = item['source']
                if row is None:
                    known = data['devices'][identity[0]] == 'complete'
                elif source == 'K03':
                    known = row.get('scan', 'UNSCANNED') != 'UNSCANNED'
                else:
                    known = source == 'policy' or source in row.get('checks', {})
                if known:
                    gone.append(dict(item, trend='本次消失'))
                else:
                    current[identity] = dict(item, trend='待补查')
            active = current
            seen.update(active)
        tickets = {(r['device'],r['asset']):r for r in con.execute('SELECT * FROM fleet_tickets WHERE closed IS NULL')}
    items = sorted([*active.values(), *gone], key=lambda x:(x['trend']=='本次消失',x['priority'],x['device'],x['client'],x['asset'],x['source'],x['rule']))
    for item in items:
        ticket = tickets.get((item['device'], item['asset']))
        item.update(owner=ticket['owner'] if ticket else None, due=ticket['due'] if ticket else None)
    return dict(batch=target, observed=data['observed'], unknown=data['unknown'],
                trends=Counter(x['trend'] for x in items),
                pending={k:Counter(x[k] for x in active.values()) for k in ('priority','device','client','asset')}, items=items)


def command(args):
    try:
        result = report(args.batch)
    except (ValueError, OverflowError):
        return 3
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return int(bool(result['pending']['device'] or result['unknown']))
