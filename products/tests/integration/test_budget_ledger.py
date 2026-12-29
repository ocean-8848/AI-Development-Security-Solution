import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from action_verification import budget_ledger, out_of_band
from human_approval import reviewers
from nonhuman_identity import agent_identities
from tool_testing.replacing import replace_everywhere
from tool_testing.people import seed


@pytest.fixture
def grant(monkeypatch):
    for pid in ('req','a1','a2','a3'):
        seed(pid,pid,'business' if pid=='req' else 'finance','010-'+pid,'DemoPassphrase123!')
    replace_everywhere(monkeypatch, agent_identities, 'check', lambda token, aud, scope, strict=False: {'act':{'sub':token},'sub':token})
    return budget_ledger.grant('a1','bot','vendor','ACC','USD',10,7,int(time.time())+600)


def test_parallel(grant):
    def run(i):
        try:
            budget_ledger.reserve(grant,str(i),6,'T1','bot','req')
            return True
        except ValueError:
            return False
    with ThreadPoolExecutor(2) as p:
        assert sum(p.map(run,[1,2])) == 1
    assert budget_ledger.report(grant)['available']==4


def test_approval(grant):
    rid=budget_ledger.reserve(grant,'one',6,'T1','bot','req')
    assert budget_ledger.reserve(grant,'one',6,'T1','bot','req')==rid
    with pytest.raises(ValueError):
        budget_ledger.reserve(grant,'one',3,'T1','bot','req')
    with pytest.raises(ValueError):
        budget_ledger.submit(rid,'invalid','bot')
    out_of_band.confirm_contact(out_of_band.set_contact('vendor','010-12345678','a1'),'a2')
    out_of_band.callback(rid,'a3','phone','confirmed')
    for who in ['a1','a2']:
        out_of_band.approve(rid,who)
    ticket=out_of_band.release(rid,'a2')
    with pytest.raises(ValueError):
        out_of_band.redeem(ticket,out_of_band.status(rid)['subject'])
    budget_ledger.submit(rid,ticket,'bot')
    with pytest.raises(ValueError):
        budget_ledger.submit(rid,ticket,'bot')
    budget_ledger.revoke(grant,'a2')
    assert budget_ledger.report(grant)['available']==4
    budget_ledger.reconcile(rid,'settled','a2','R1')
    budget_ledger.reconcile(rid,'delivered','a2','R2')
    assert budget_ledger.report(grant)['orders'][0]['state']=='delivered'
    with pytest.raises(ValueError):
        budget_ledger.reconcile(rid,'failed','a2','R3')


def test_denials(grant):
    for amount,source,agent in [(1,'T4','bot'),(1,'T3','bot'),(8,'T1','bot'),(1,'T1','wrong')]:
        with pytest.raises(ValueError):
            budget_ledger.reserve(grant,'bad',amount,source,agent,'req')
    budget_ledger.reserve(grant,'one',6,'T2','bot','req')
    budget_ledger.revoke(grant,'a1')
    assert budget_ledger.report(grant)['available']==10
    with pytest.raises(ValueError):
        budget_ledger.reserve(grant,'two',1,'T1','bot','req')


def released(grant):
    rid = budget_ledger.reserve(grant, 'one', 6, 'T1', 'bot', 'req')
    out_of_band.callback(rid, 'a3', 'phone', 'confirmed')
    for who in ('a1', 'a2'):
        out_of_band.approve(rid, who)
    return rid, out_of_band.release(rid, 'a2')


def fail_at(monkeypatch, event):
    """The ledger stops right after its own change, before the transaction ends."""
    real = budget_ledger.emit

    def emit(name, *a, **k):
        if name == event:
            raise OSError('disk full')
        return real(name, *a, **k)
    monkeypatch.setattr(budget_ledger, 'emit', emit)


def test_the_ticket_and_the_order_change_together_or_not_at_all(grant, monkeypatch):
    rid, ticket = released(grant)
    with monkeypatch.context() as m:
        fail_at(m, 'spend_pending')
        with pytest.raises(OSError):
            budget_ledger.submit(rid, ticket, 'bot')
    assert out_of_band.status(rid)['state'] == 'released' and budget_ledger.report(grant)['orders'][0]['state'] == 'reserved'
    budget_ledger.submit(rid, ticket, 'bot')  # the ticket is still good
    assert out_of_band.status(rid)['state'] == 'executed' and budget_ledger.report(grant)['orders'][0]['state'] == 'pending'


def test_revoking_ends_the_grant_and_its_requests_together_or_not_at_all(grant, monkeypatch):
    rid, ticket = released(grant)
    with monkeypatch.context() as m:
        fail_at(m, 'spend_revoked')
        with pytest.raises(OSError):
            budget_ledger.revoke(grant, 'a1')
    assert out_of_band.status(rid)['state'] == 'released' and budget_ledger.report(grant)['active']
    budget_ledger.revoke(grant, 'a1')
    assert out_of_band.status(rid)['state'] == 'cancelled' and not budget_ledger.report(grant)['active']
    with pytest.raises(ValueError):
        budget_ledger.submit(rid, ticket, 'bot')


def test_the_entry_of_the_ledger_takes_only_budget_orders(grant):
    """The other way round, redeem() refuses a budget order: see test_approval."""
    from inspection_runtime.state_store import db
    rid = out_of_band.request('payment', 'req', 'video', {'payee': 'vendor', 'account': 'ACC', 'amount': 5})
    with db():
        with pytest.raises(out_of_band.VerifyError, match='不是预算订单'):
            out_of_band.redeem_for_budget(rid + '.x', {'payee': 'vendor', 'account': 'ACC', 'amount': 5})
        with pytest.raises(out_of_band.VerifyError, match='不是预算订单'):
            out_of_band.cancel_for_budget([rid])
    assert out_of_band.status(rid)['state'] == 'waiting'
