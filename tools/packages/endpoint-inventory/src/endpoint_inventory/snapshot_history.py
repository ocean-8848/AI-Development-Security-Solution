"""K02 Single-scope offline snapshots and evidence-based removal tickets."""
import json
from datetime import date, datetime, timezone

from pydantic import TypeAdapter

from inspection_runtime.state_store import canonical, db, emit, rows, sha
from .snapshot_inventory import Label, inventory, needs_review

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


def save(raw, observed):
    report = inventory(raw)
    when = datetime.fromisoformat(observed)
    if not when.tzinfo or when > datetime.now(timezone.utc):
        raise ValueError('需要含时区的实际采集时间')
    stamp = when.astimezone(timezone.utc).isoformat(timespec='microseconds')
    digest = sha(canonical(raw))
    with db(SCHEMA) as con:
        _, previous = latest(con)
        if previous and (stamp <= previous['observed'] or previous['devices'].keys() != report['devices'].keys()):
            raise ValueError('需要同一设备范围的更新批次')
        report['observed'] = stamp
        batch = con.execute('INSERT INTO fleet_batches(observed,payload,digest) VALUES(?,?,?)',
                            (stamp, canonical(report), digest)).lastrowid
        emit('fleet_import', 'shadow', batch=batch, digest=digest, observed=stamp)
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


def open_tickets():
    with db(SCHEMA, write=False) as con:
        return rows(con.execute('SELECT * FROM fleet_tickets WHERE closed IS NULL'))


def assign(device, key, owner, due):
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
        emit('fleet_assign', 'shadow', ticket=ticket, batch=batch, owner=owner, due=deadline, device=device, asset=key)
        return ticket


def retest(ticket, reviewer):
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
        elif report['devices'].get(device) != 'complete':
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
                return {(r['device'], r['client'], r['key']) for r in data['observations']}
            old, current = links(prev), links(report)
            report['changes'] = [(*link, '新观察') for link in sorted(current-old)] + [
                (*link, '本次未见' if report['devices'][link[0]] == 'complete' else '待补查')
                for link in sorted(old-current)]
        return dict(batch=batch, history=history, tickets=tickets, **report)


def command(args):
    try:
        if args.action == 'assign':
            print(assign(args.device, args.key, args.owner, args.due))
        elif args.action == 'retest':
            result = retest(args.ticket, args.reviewer)
            print(result)
            return int(result != 'verified')
        else:
            print(json.dumps(dashboard(), ensure_ascii=False, indent=2))
        return 0
    except (ValueError, OverflowError):
        print('请核对风险、工单状态、日期及人员代号。')
        return 3
