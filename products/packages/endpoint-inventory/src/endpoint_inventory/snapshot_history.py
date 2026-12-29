"""K02 Single-scope offline snapshots and evidence-based removal tickets."""
import json
import sys
from datetime import date, datetime, timezone

from pydantic import TypeAdapter

from human_approval import reviewers
from inspection_runtime.state_store import canonical, db, emit, rows, sha
from . import fleetdm_sightings
from .snapshot_inventory import Label, inventory, needs_review, signals

ROLES = ("security", "admin")
SCHEMA = '''
CREATE TABLE IF NOT EXISTS fleet_batches(
 id INTEGER PRIMARY KEY, observed TEXT UNIQUE, payload TEXT, digest TEXT);
CREATE TABLE IF NOT EXISTS fleet_tickets(
 id INTEGER PRIMARY KEY, device TEXT, asset TEXT, owner TEXT, due TEXT,
 opened INTEGER, closed INTEGER, result TEXT, reviewer TEXT, checked INTEGER);
CREATE UNIQUE INDEX IF NOT EXISTS fleet_active ON fleet_tickets(device,asset) WHERE closed IS NULL;
'''


def latest(con):
    row = con.execute('SELECT * FROM fleet_batches ORDER BY id DESC LIMIT 1').fetchone()
    if row:
        return row['id'], json.loads(row['payload'])
    return 0, {}


class BatchRefused(ValueError):
    """The text names computers and times only, so it can be shown."""


def serious(row):
    """The rules of this item that need a person now."""
    return {(source, rule): control for source, rule, priority, control in signals(row) if priority <= 'P1'}


def announce(before, after):
    """One event for each item with a serious finding that was not there before. K16 makes the alert (UC-33)."""
    old = {}
    for row in before:
        old.setdefault((row['device'], row['client'], row['key']), set()).update(serious(row))
    for row in after:
        new = {k: c for k, c in serious(row).items() if k not in old.get((row['device'], row['client'], row['key']), ())}
        if new:
            emit('endpoint_risk', 'shadow', device=row['device'], user=row.get('user') or '', client=row['client'], asset=row['key'], severity='high',
                 rules=sorted(rule for _, rule in new), controls=sorted({c for x in new.values() for c in x.split(',') if c}))


def save(raw, observed):
    report = inventory(raw)
    when = datetime.fromisoformat(observed)
    if not when.tzinfo or when > datetime.now(timezone.utc):
        raise BatchRefused('采集时间要含时区，并且不晚于现在')
    stamp = when.astimezone(timezone.utc).isoformat(timespec='microseconds')
    digest = sha(canonical(raw))
    with db(SCHEMA) as con:
        _, previous = latest(con)
        if previous and stamp <= previous['observed']:
            raise BatchRefused(f"采集时间不晚于上一批（{previous['observed']}）")
        retired = set(raw.get('retired', []))
        if left := sorted(previous.get('devices', {}).keys() - report['devices'].keys() - retired):
            raise BatchRefused(f"缺少上一批有的设备：{'、'.join(left[:20])}。设备已停用时，写进 retired；没有上报时，留在 expected")
        report['observed'] = stamp
        batch = con.execute('INSERT INTO fleet_batches(observed,payload,digest) VALUES(?,?,?)',
                            (stamp, canonical(report), digest)).lastrowid
        emit('fleet_import', 'shadow', batch=batch, digest=digest, observed=stamp)
        announce(previous.get('observations', []), report['observations'])
        return batch


def newest():
    """The number of the last batch, or None."""
    with db(SCHEMA, write=False) as con:
        return con.execute('SELECT max(id) FROM fleet_batches').fetchone()[0]


def batches(last):
    """(number, report) of every batch up to this one, oldest first. Read it inside one db(write=False) with the other questions, so that all answers are from one moment."""
    with db(SCHEMA, write=False) as con:
        for batch, payload in con.execute('SELECT id,payload FROM fleet_batches WHERE id<=? ORDER BY id', (last,)):
            yield batch, json.loads(payload)


def fleet_sightings():
    """What Fleet has seen, for the question who has a component: ({device: {table: time}} of every computer in the scope, {} for one without a result; every item, also one that the last result does not have).
    An item that is not in the last result can still be there, so it is kept, with `last` False."""
    with db(SCHEMA, write=False) as con:
        devices = latest(con)[1].get('devices', {})
        found, items = fleetdm_sightings.collect(json.loads(payload) for (payload,) in con.execute(
            "SELECT payload FROM fleet_batches WHERE json_extract(payload,'$.fleet') IS NOT NULL ORDER BY id"))
    return {d: found.get(d, {}) for d in devices} if found else {}, items


def open_tickets():
    with db(SCHEMA, write=False) as con:
        return rows(con.execute('SELECT * FROM fleet_tickets WHERE closed IS NULL'))


def assign(device, key, owner, due):
    by = reviewers.here('分派移除工单', *ROLES)
    TypeAdapter(Label).validate_python(owner)
    deadline = date.fromisoformat(due).isoformat()
    with db(SCHEMA) as con:
        batch, report = latest(con)
        if not any(r['device'] == device and r['key'] == key and needs_review(r)
                   for r in report.get('observations', [])):
            raise ValueError('没有对应风险')
        if con.execute('SELECT 1 FROM fleet_tickets WHERE device=? AND asset=? AND closed IS NULL',
                       (device, key)).fetchone():
            raise ValueError('已有工单')
        ticket = con.execute('INSERT INTO fleet_tickets(device,asset,owner,due,opened) VALUES(?,?,?,?,?)',
                             (device, key, owner, deadline, batch)).lastrowid
        emit('fleet_assign', 'shadow', ticket=ticket, batch=batch, owner=owner, due=deadline, device=device, asset=key, by=by)
        return ticket


def _last_sightings(last, wanted):
    """{(device, client, key): how it was seen last, with the newest time of each table} of every link that is `wanted`, in the batches up to this one."""
    found = {}
    for _, data in batches(last):
        for r in data['observations']:
            if wanted(link := (r['device'], r['client'], r['key'])):
                found[link] = fleetdm_sightings.newest(found.get(link), r)
    return found


def retest(ticket, reviewer):
    reviewers.require(reviewer, '复测移除工单', *ROLES)
    TypeAdapter(Label).validate_python(reviewer)
    with db(SCHEMA) as con:
        row = con.execute('SELECT * FROM fleet_tickets WHERE id=? AND closed IS NULL', (ticket,)).fetchone()
        if not row or row['owner'] == reviewer:
            raise ValueError('工单无效或复核人与负责人相同')
        batch, report = latest(con)
        device = row['device']
        if batch <= row['opened']:
            result = 'stale'
        elif device in report['impact'].get(row['asset'], []):
            result = 'present'
        elif not all(fleetdm_sightings.absent(report, r) for r in _last_sightings(batch, lambda x: (x[0], x[2]) == (device, row['asset'])).values()):
            result = 'unknown'
        else:
            result = 'verified'
        con.execute('UPDATE fleet_tickets SET closed=?,result=?,reviewer=?,checked=? WHERE id=?',
                    (batch if result == 'verified' else None, result, reviewer, batch, ticket))
        emit('fleet_retest', 'shadow', ticket=ticket, batch=batch, reviewer=reviewer, result=result)
        return result


def dashboard(selected=None):
    with db(SCHEMA, write=False) as con:
        batch, report = latest(con)
        if selected is not None:
            item = con.execute('SELECT payload FROM fleet_batches WHERE id=?', (selected,)).fetchone()
            if item is None:
                raise LookupError('批次不存在')
            batch, report = selected, json.loads(item['payload'])
        history = rows(con.execute('''SELECT id,observed,digest,
            json_array_length(payload,'$.unknown') AS gaps,
            json_array_length(payload,'$.observations') AS observations
            FROM fleet_batches ORDER BY id DESC LIMIT 20'''))
        tickets = rows(con.execute('SELECT * FROM fleet_tickets ORDER BY closed IS NOT NULL, id DESC'))
        if batch > 1:
            prev = json.loads(con.execute('SELECT payload FROM fleet_batches WHERE id=?', (batch-1,)).fetchone()[0])
            def links(data):
                return {(r['device'], r['client'], r['key']): r for r in data['observations']}
            old, current = links(prev), links(report)
            new, lost = sorted(current.keys()-old.keys()), old.keys()-current.keys()
            seen = _last_sightings(batch-1, lost.__contains__) if lost else {}
            report['changes'] = [(*link, '新观察') for link in new] + [
                (*link, '设备已退出' if link[0] not in report['devices'] else '本次未见' if fleetdm_sightings.absent(report, seen[link]) else '待补查')
                for link in sorted(lost)]
        return dict(batch=batch, history=history, tickets=tickets, **report)


def command(args):
    try:
        if args.action == 'assign':
            reviewers.login_as(args.by)
            print(assign(args.device, args.key, args.owner, args.due))
        elif args.action == 'retest':
            reviewers.login(args.reviewer)
            result = retest(args.ticket, args.reviewer)
            print(result)
            if result == 'verified':  # what was asked is the source that saw it, and nothing else
                print('只说明原来看到它的来源里没有再看到，不能说设备上没有', file=sys.stderr)
            return int(result != 'verified')
        else:
            print(json.dumps(dashboard(), ensure_ascii=False, indent=2))
        return 0
    except reviewers.PeopleError as e:
        print(e)
        return 3
    except (ValueError, OverflowError):
        print('请核对风险、工单状态、日期及人员代号。')
        return 3
