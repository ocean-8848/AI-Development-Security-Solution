import json
import pytest
from adss import fleet_history as hist, fleet_console, fleet_risk


def batch(state='complete', present=True):
    asset = dict(client='Demo', kind='client', name='Demo', version='1')
    return dict(expected=['D'], approved=['client:Demo@1'], snapshots=[dict(device='D', coverage=state, assets=[asset] if present else [])])


def save(day, raw):
    hist.save(raw, f'2025-01-0{day}T00:00:00Z')


@pytest.mark.parametrize('module', ['K13','K29','K30','K31'])
def test_import(tmp_path, module):
    p = tmp_path/'result.json'
    p.write_text(json.dumps({'result':'reject','findings':[dict(rule='DEMO1',severity='HIGH',control='DEV-02',evidence='Private',file='Private')]}))
    raw = batch()
    fleet_risk.attach(raw,[f'D,Demo,client:Demo@1,{module}={p}'])
    save(1,raw)
    hist.assign('D','client:Demo@1','ops','2030-01-01')
    r = fleet_risk.report()
    assert 'Private' not in str(hist.dashboard())
    assert r['items'][0]['owner']=='ops' and r['items'][0]['priority']=='P1'
    assert 'DEV-02' in fleet_console.render({'view':'risks'})
    save(2,batch())
    assert fleet_risk.report()['items'][0]['trend']=='待补查'
    with pytest.raises(ValueError):
        fleet_risk.attach(batch(),[f'D,Other,client:Demo@1,{module}={p}'])


def test_changes():
    raw = batch()
    raw['denied'] = raw.pop('approved')
    for i, (data, expected) in enumerate([(raw,'新增'),(batch('partial',False),'待补查'),(raw,'持续'),(batch(),'本次消失'),(raw,'复发')],1):
        save(i,data)
        assert fleet_risk.report()['items'][0]['trend']==expected
    assert fleet_risk.report(1)['items'][0]['trend']=='新增'
