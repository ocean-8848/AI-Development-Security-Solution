import json
from argparse import ArgumentParser

from endpoint_inventory import inventory_command, investigation_view, macos_collection, snapshot_history


def run(monkeypatch, *args):
    monkeypatch.setattr(macos_collection, 'current', lambda: {'expected':['Mac-local'], 'snapshots':[dict(device='Mac-local', coverage='partial', assets=[])]})
    parser = ArgumentParser()
    inventory_command.arguments(parser)
    a = parser.parse_args(['local', *args])
    return a.fn(a)


def test_components(monkeypatch, tmp_path, capsys):
    folder = tmp_path/'summary'
    folder.mkdir()
    skill = folder/'SKILL.md'
    skill.write_text('Private document text')
    cfg = tmp_path/'mcp.json'
    cfg.write_text(json.dumps({'mcpServers':{'docs':{'url':'http://docs.example/private','headers':{'Authorization':'PrivateHeader123456'}}}}))
    args = ['--skill-dir',f'Claude={tmp_path}','--mcp-config',f'Cursor={cfg}']
    assert run(monkeypatch,*args) == 1
    assert 'Skill 只用规则检查，没有让大模型判断' in capsys.readouterr().out
    first = snapshot_history.dashboard()
    assert len(first['observations']) == 2
    mcp = next(x for x in first['observations'] if x['client']=='Cursor')
    assert 'M002' in mcp['rules'] and mcp['scan']=='REJECT'
    page = investigation_view.render({'view':'components'})
    assert 'M002' in page and '静态检查（只用规则）' in page
    policy = tmp_path/'policy.json'
    policy.write_text(json.dumps({'approved':[mcp['key']]}))
    skill.write_text('Updated document')
    assert run(monkeypatch,*args,'--policy',str(policy)) == 1
    second = snapshot_history.dashboard()
    assert len(second['changes']) == 2
    assert any(r['status']=='approved' and r['scan']=='REJECT' for r in second['observations'])
    assert snapshot_history.assign('Mac-local',mcp['key'],'it','2030-01-01')
    captured = str(capsys.readouterr()) + json.dumps(second)
    for s in ['Private','docs.example',str(tmp_path)]:
        assert s not in captured


def test_toml_and_invalid(monkeypatch, tmp_path):
    cfg = tmp_path/'config.toml'
    cfg.write_text('[mcp_servers.docs]\ncommand="example"')
    args = ['--mcp-config',f'Codex={cfg}']
    assert run(monkeypatch,*args) == 1
    assert snapshot_history.dashboard()['observations'][0]['scan']=='PASS'
    cfg.write_text('not toml')
    assert run(monkeypatch,*args)==3
    assert snapshot_history.dashboard()['batch']==1
    link = tmp_path/'link.toml'
    link.symlink_to(cfg)
    assert run(monkeypatch,'--mcp-config',f'Codex={link}')==3
