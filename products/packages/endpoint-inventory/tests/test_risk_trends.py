import json

import pytest

from endpoint_inventory import investigation_view, risk_trends, snapshot_history


def batch(state='complete', present=True):
    asset = dict(client='Demo', kind='client', name='Demo', version='1')
    return dict(expected=['D'], approved=['client:Demo@1'], snapshots=[dict(device='D', coverage=state, assets=[asset] if present else [])])


def save(day, raw):
    snapshot_history.save(raw, f'2025-01-0{day}T00:00:00Z')


@pytest.mark.parametrize('module', ['K13','K29','K30','K31'])
def test_import(tmp_path, module):
    p = tmp_path/'result.json'
    p.write_text(json.dumps({'result':'reject','findings':[dict(rule='DEMO1',severity='HIGH',control='DEV-02',evidence='Private',file='Private')]}))
    raw = batch()
    risk_trends.attach(raw,[f'D,Demo,client:Demo@1,{module}={p}'])
    save(1,raw)
    snapshot_history.assign('D','client:Demo@1','ops','2030-01-01')
    r = risk_trends.report()
    assert 'Private' not in str(snapshot_history.dashboard())
    assert r['items'][0]['owner']=='ops' and r['items'][0]['priority']=='P1'
    assert 'DEV-02' in investigation_view.render({'view':'risks'})
    assert '返回控制台' in investigation_view.render({}, console=True) and '返回控制台' not in investigation_view.render({})
    save(2,batch())
    assert risk_trends.report()['items'][0]['trend']=='待补查'
    with pytest.raises(ValueError):
        risk_trends.attach(batch(),[f'D,Other,client:Demo@1,{module}={p}'])


def test_changes():
    raw = batch()
    raw['denied'] = raw.pop('approved')
    for i, (data, expected) in enumerate([(raw,'新增'),(batch('partial',False),'待补查'),(raw,'持续'),(batch(),'本次消失'),(raw,'复发')],1):
        save(i,data)
        assert risk_trends.report()['items'][0]['trend']==expected
    assert risk_trends.report(1)['items'][0]['trend']=='新增'
