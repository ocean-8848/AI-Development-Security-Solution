"""K22 Local delegated budget ledger. Never calls a wallet or exchange."""
import json
import re
import time
from getpass import getpass

from human_approval import reviewers
from inspection_runtime.state_store import db, emit, new_id, rows
from security_policies.trust_risk_matrix import MATRIX
from . import out_of_band
from .other_tools import identities

SCHEMA = '''CREATE TABLE IF NOT EXISTS spend_grants(id TEXT PRIMARY KEY, agent TEXT, payee TEXT, account TEXT,
 unit TEXT, ceiling INTEGER, per_order INTEGER, expires INTEGER, revoked INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS spend_orders(id TEXT PRIMARY KEY, gid TEXT, ref TEXT, amount INTEGER,
 trust TEXT, requester TEXT, state TEXT, settlement TEXT UNIQUE, delivery TEXT UNIQUE, UNIQUE(gid,ref));
'''


def finance(by):
    if reviewers.get(by)['role'] != 'finance':
        raise ValueError('需要财务角色')


def grant(by, agent, payee, account, unit, ceiling, per_order, expires):
    finance(by)
    out_of_band.payee_key(payee)
    if not all(type(x) is int for x in (ceiling, per_order, expires)) or not (
            0 < per_order <= ceiling <= 10**15 and time.time() < expires < 2**63):
        raise ValueError('额度、期限无效')
    if not agent or not account or not re.fullmatch('[A-Z]{3,10}', unit):
        raise ValueError('缺少主体、账户或计量单位')
    gid = new_id('BUD')
    with db(SCHEMA) as c:
        c.execute('INSERT INTO spend_grants VALUES(?,?,?,?,?,?,?,?,0)',
                  (gid, agent, payee, account, unit, ceiling, per_order, expires))
        emit('spend_grant', 'verify', user=by, grant=gid, agent=agent, ceiling=ceiling, unit=unit)
    return gid


def _get(c, gid):
    g = c.execute('SELECT * FROM spend_grants WHERE id=?', (gid,)).fetchone()
    if not g:
        raise ValueError('授权不存在')
    return g


def _check(c, gid, token, requester):
    g = _get(c, gid)
    claims = identities().check(token, 'adss-spend', 'spend:request')
    if claims['act']['sub'] != g['agent'] or claims.get('sub') not in (g['agent'], requester):
        raise ValueError('代理或委托人不匹配')
    if g['revoked'] or time.time() >= g['expires'] or out_of_band.frozen(g['payee']):
        raise ValueError('已撤销、已过期或商户被冻结')
    return g


def _available(c, g):
    used = c.execute("SELECT COALESCE(SUM(amount),0) FROM spend_orders WHERE gid=? AND state NOT IN ('failed','cancelled')", (g['id'],)).fetchone()[0]
    return g['ceiling'] - used


def reserve(gid, ref, amount, trust, token, requester):
    if MATRIX.get(trust, {}).get('R3') != 'needs_approval':
        emit('spend_denied', 'verify', grant=gid, reason='source')
        raise ValueError('来源不允许')
    if not re.fullmatch('[a-zA-Z0-9._-]{1,96}', ref) or type(amount) is not int or amount <= 0:
        raise ValueError('订单号或金额无效')
    with db(SCHEMA) as c:
        g = _check(c, gid, token, requester)
        old = c.execute('SELECT * FROM spend_orders WHERE gid=? AND ref=?', (gid,ref)).fetchone()
        if old:
            if (old['amount'],old['trust'],old['requester']) != (amount,trust,requester):
                raise ValueError('同一业务编号的参数发生变化')
            return old['id']
        if amount > min(g['per_order'], _available(c,g)):
            raise ValueError('超过单笔或累计上限')
        subject = dict(grant=gid, ref=ref, agent=g['agent'], payee=g['payee'], account=g['account'],
                       amount=amount, unit=g['unit'], trust=trust)
        rid = out_of_band.request('payment', requester, 'system', subject)
        c.execute("INSERT INTO spend_orders VALUES(?,?,?,?,?,?,'reserved',NULL,NULL)", (rid,gid,ref,amount,trust,requester))
        emit('spend_reserved', 'verify', grant=gid, order=rid, amount=amount, trust=trust)
        return rid


def submit(rid, ticket, token):
    with db(SCHEMA) as c:
        order = c.execute("SELECT * FROM spend_orders WHERE id=? AND state='reserved'", (rid,)).fetchone()
        if not order or ticket.partition('.')[0] != rid:
            raise ValueError('无有效预占或凭据不匹配')
        g = _check(c, order['gid'], token, order['requester'])
        reviewers.get(order['requester'])
        subject = dict(grant=g['id'],ref=order['ref'],agent=g['agent'],payee=g['payee'],account=g['account'],
                       amount=order['amount'],unit=g['unit'],trust=order['trust'])
        out_of_band.redeem_for_budget(ticket, subject)
        c.execute("UPDATE spend_orders SET state='pending' WHERE id=?", (rid,))
        emit('spend_pending', 'verify', order=rid, grant=g['id'])


def revoke(gid, by):
    finance(by)
    with db(SCHEMA) as c:
        _get(c,gid)
        c.execute('UPDATE spend_grants SET revoked=1 WHERE id=?',(gid,))
        out_of_band.cancel_for_budget([r['id'] for r in c.execute("SELECT id FROM spend_orders WHERE gid=? AND state='reserved'", (gid,))])
        c.execute("UPDATE spend_orders SET state='cancelled' WHERE gid=? AND state='reserved'",(gid,))
        emit('spend_revoked','verify',grant=gid,user=by)


def reconcile(rid, result, by, receipt):
    finance(by)
    if result not in ('failed','settled','delivered') or not re.fullmatch('[a-zA-Z0-9._-]{1,96}',receipt):
        raise ValueError('无效回执')
    column, needed = ('delivery','settled') if result=='delivered' else ('settlement','pending')
    with db(SCHEMA) as c:
        if c.execute('SELECT 1 FROM spend_orders WHERE settlement=? OR delivery=?',(receipt,receipt)).fetchone():
            raise ValueError('回执已使用')
        if not c.execute(f'UPDATE spend_orders SET state=?, {column}=? WHERE id=? AND state=?',
                         (result,receipt,rid,needed)).rowcount:
            raise ValueError('对账状态不匹配')
        emit('spend_reconciled','verify',order=rid,user=by,result=result,receipt=receipt)


def report(gid):
    with db(SCHEMA) as c:
        g = _get(c,gid)
        return dict(grant=gid,agent=g['agent'],unit=g['unit'],ceiling=g['ceiling'],available=_available(c,g),
                    active=not g['revoked'] and time.time()<g['expires'],
                    orders=rows(c.execute('SELECT * FROM spend_orders WHERE gid=?',(gid,))))


def arguments(p):
    commands = p.add_subparsers(dest='op',required=True)
    for op, fields in {'grant':'agent payee account unit ceiling per_order expires','reserve':'gid ref amount trust',
                       'submit':'rid','revoke':'gid','reconcile':'rid result receipt','report':'gid'}.items():
        cmd = commands.add_parser(op)
        for field in fields.split():
            cmd.add_argument(field,type=int if field in ('amount','ceiling','per_order','expires') else str)
        cmd.add_argument('--by',required=True)


def run(a):
    reviewers.login(a.by)
    if a.op=='grant':
        print(grant(a.by,a.agent,a.payee,a.account,a.unit,a.ceiling,a.per_order,a.expires))
    elif a.op=='reserve':
        identities()  # says that the tool is absent before it asks for a token
        print(reserve(a.gid,a.ref,a.amount,a.trust,getpass('代理令牌：'),a.by))
    elif a.op=='submit':
        finance(a.by)
        identities()
        submit(a.rid,getpass('一次性凭据：'),getpass('代理令牌：'))
    elif a.op=='revoke':
        revoke(a.gid,a.by)
    elif a.op=='reconcile':
        reconcile(a.rid,a.result,a.by,a.receipt)
    else:
        finance(a.by)
        print(json.dumps(report(a.gid),ensure_ascii=False,indent=2))
    return 0
