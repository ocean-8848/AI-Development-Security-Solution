import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from adss import spend, people, verify


@pytest.fixture
def grant(monkeypatch):
    for pid in ('req','a1','a2','a3'):
        people.add(pid,pid,'business' if pid=='req' else 'finance','010-'+pid,'DemoPassphrase123!')
    monkeypatch.setattr(spend.identity,'check',lambda token, aud, scope, strict: {'act':{'sub':token},'sub':token})
    return spend.grant('a1','bot','vendor','ACC','USD',10,7,int(time.time())+600)


def test_parallel(grant):
    def run(i):
        try:
            spend.reserve(grant,str(i),6,'T1','bot','req')
            return True
        except ValueError:
            return False
    with ThreadPoolExecutor(2) as p:
        assert sum(p.map(run,[1,2])) == 1
    assert spend.report(grant)['available']==4


def test_approval(grant):
    rid=spend.reserve(grant,'one',6,'T1','bot','req')
    assert spend.reserve(grant,'one',6,'T1','bot','req')==rid
    with pytest.raises(ValueError):
        spend.reserve(grant,'one',3,'T1','bot','req')
    with pytest.raises(ValueError):
        spend.submit(rid,'invalid','bot')
    verify.confirm_contact(verify.set_contact('vendor','010-12345678','a1'),'a2')
    verify.callback(rid,'a3','phone','confirmed')
    for who in ['a1','a2']:
        verify.approve(rid,who)
    ticket=verify.release(rid,'a2')
    with pytest.raises(ValueError):
        verify.redeem(ticket,verify.status(rid)['subject'])
    spend.submit(rid,ticket,'bot')
    with pytest.raises(ValueError):
        spend.submit(rid,ticket,'bot')
    spend.revoke(grant,'a2')
    assert spend.report(grant)['available']==4
    spend.reconcile(rid,'settled','a2','R1')
    spend.reconcile(rid,'delivered','a2','R2')
    assert spend.report(grant)['orders'][0]['state']=='delivered'
    with pytest.raises(ValueError):
        spend.reconcile(rid,'failed','a2','R3')


def test_denials(grant):
    for amount,source,agent in [(1,'T4','bot'),(1,'T3','bot'),(8,'T1','bot'),(1,'T1','wrong')]:
        with pytest.raises(ValueError):
            spend.reserve(grant,'bad',amount,source,agent,'req')
    spend.reserve(grant,'one',6,'T2','bot','req')
    spend.revoke(grant,'a1')
    assert spend.report(grant)['available']==10
    with pytest.raises(ValueError):
        spend.reserve(grant,'two',1,'T1','bot','req')
