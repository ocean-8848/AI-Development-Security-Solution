import json
import plistlib
from argparse import ArgumentParser

from endpoint_inventory import inventory_command, macos_collection, snapshot_history
from endpoint_inventory.snapshot_inventory import inventory


def test_local_sources(tmp_path):
    for name in ['.cursor', '.opencode', '.config/opencode']:
        (tmp_path / name).mkdir(parents=True)
    app = tmp_path / 'OpenCode.app/Contents'
    app.mkdir(parents=True)
    (app/'Info.plist').write_bytes(plistlib.dumps({'CFBundleShortVersionString':'3.1'}))
    binary = tmp_path/'opencode'
    binary.write_text('#!/bin/sh\ntouch '+str(tmp_path/'ran'))
    binary.chmod(0o755)
    raw = macos_collection.collect(tmp_path, [tmp_path], str(tmp_path))
    result = inventory(raw)
    assert not (tmp_path/'ran').exists()
    assert str(tmp_path) not in json.dumps(result)
    assert {x['source'] for x in result['observations']} == {'desktop','cli','trace'}
    assert len(result['observations']) == 3
    assert 'client:OpenCode-desktop@3.1' in result['impact']
    assert result['unknown'] == ['Mac-local']


def test_metadata_and_policy(tmp_path, monkeypatch):
    app = tmp_path/'ChatGPT.app/Contents'
    app.mkdir(parents=True)
    (app/'Info.plist').write_bytes(b'broken')
    pkg = tmp_path/'lib'
    pkg.mkdir()
    (pkg/'package.json').write_text('{"name":"@openai/codex","version":"2.1"}')
    (pkg/'main').touch(mode=0o755)
    (tmp_path/'codex').symlink_to(pkg/'main')
    raw = macos_collection.collect(tmp_path, [tmp_path], str(tmp_path))
    monkeypatch.setattr(macos_collection,'current',lambda:raw.copy())
    p = ArgumentParser()
    inventory_command.arguments(p)
    policy = tmp_path/'rules.json'
    args = p.parse_args(['local','--policy',str(policy)])
    policy.write_text('{"approved":["client:Codex-cli@2.1","client:ChatGPT-desktop@unknown"]}')
    assert args.fn(args) == 1
    assert {r['key']:r['status'] for r in snapshot_history.dashboard()['observations']} == {
        'client:Codex-cli@2.1':'approved','client:ChatGPT-desktop@unknown':'review'}
    policy.write_text('{"expected":["other"]}')
    assert args.fn(args) == 3
    assert snapshot_history.dashboard()['batch'] == 1
