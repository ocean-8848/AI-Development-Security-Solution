import json
from argparse import ArgumentParser

import pytest

from endpoint_inventory import inventory_command, investigation_view, macos_collection, snapshot_history


def run(monkeypatch, *args):
    monkeypatch.setattr(macos_collection, 'current', lambda:
                        {'expected':['Mac-local'], 'snapshots':[dict(device='Mac-local', coverage='partial', assets=[])]})
    parser = ArgumentParser()
    inventory_command.arguments(parser)
    a = parser.parse_args(['local', *args])
    return a.fn(a)


def test_endpoint_lifecycle(monkeypatch, tmp_path, capsys):
    cfg = tmp_path / 'client.json'
    cfg.write_text(json.dumps({'env':{'OPENAI_BASE_URL':'https://API.OpenAI.com:443/Private?token=Private',
                                      'OTHER':'Private'}}))
    toml = tmp_path / 'config.toml'
    toml.write_text('[model_providers.custom]\nbase_url="https://api.openai.com/v1"')
    pol = tmp_path / 'policy.json'
    key = 'endpoint:api.openai.com@https-443'
    pol.write_text(json.dumps({'approved':[key], 'denied':['endpoint:api.openai.com@http-80']}))
    args = ['--model-config',f'A={cfg}','--model-config',f'B={toml}','--policy',str(pol)]
    assert run(monkeypatch, *args) == 1
    d = snapshot_history.dashboard()
    assert d['impact'] == {key:['Mac-local']}
    assert [r['status'] for r in d['observations']] == ['approved']*2
    assert '已知服务商' in investigation_view.render({'view':'models'})
    assert 'Private' not in str(d) + str(capsys.readouterr())
    cfg.write_text('{"base_url":"http://api.openai.com"}')
    assert run(monkeypatch, *args) == 1
    assert len(snapshot_history.dashboard()['changes']) == 2
    assert 'http://api.openai.com:80' in investigation_view.render({'view':'models','status':'denied'})
    assert 'http://api.openai.com:80' not in investigation_view.render({'view':'models','status':'approved'})


@pytest.mark.parametrize('value', ['https://user:Private@api.openai.com','https://bad host','file:///Private','https://a:0','${HOST}',None])
def test_bad_endpoint(monkeypatch, tmp_path, value, capsys):
    cfg = tmp_path/'config.json'
    cfg.write_text(json.dumps({'base_url':value}))
    assert run(monkeypatch,'--model-config',f'A={cfg}') == 3
    assert 'Private' not in str(capsys.readouterr())
    assert snapshot_history.dashboard()['batch'] == 0
