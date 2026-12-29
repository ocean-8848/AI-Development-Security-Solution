import json

import pytest
from pydantic import ValidationError

from endpoint_inventory.snapshot_inventory import inventory


def snapshot(device='A', state='complete', **extra):
    return dict(device=device, coverage=state, assets=[dict(client='Cursor', kind='mcp', name='docs', version='1')], **extra)


def test_reverse_index_and_scope():
    a = snapshot()
    a['assets'] *= 2
    result = inventory(dict(expected=['A', 'B', 'C'], snapshots=[snapshot('B','partial'), a], denied=['mcp:docs@1']))
    assert result['impact']['mcp:docs@1'] == ['A', 'B']
    assert result['unknown'] == ['B', 'C']
    assert result['devices']['C'] == 'missing'
    assert len(result['observations']) == 2
    assert {r['status'] for r in result['observations']} == {'denied'}


def test_approval_is_exact():
    data = dict(expected=['A'], snapshots=[snapshot()], approved=['mcp:docs@2'])
    assert inventory(data)['observations'][0]['status'] == 'review'
    data['approved'] = ['mcp:docs@1']
    assert inventory(data)['observations'][0]['status'] == 'approved'


@pytest.mark.parametrize('changes', [dict(snapshots=[snapshot(),snapshot()]), dict(expected=['B']),
    dict(snapshots=[snapshot(prompt='text-of-a-person')]), dict(approved=['x'], denied=['x']),
    dict(snapshots=[snapshot(state='unsupported')]), dict(approved=['mcp:docs@1'], denied=['mcp:docs@1'])])
def test_reject_ambiguous_input(changes):
    data = dict(expected=['A'], snapshots=[snapshot()])
    with pytest.raises((ValidationError, ValueError)):
        inventory(data | changes)


def test_cli(tmp_path, capsys):
    from endpoint_inventory.inventory_command import arguments
    from argparse import ArgumentParser
    parser = ArgumentParser()
    arguments(parser)
    path = tmp_path / 'batch.json'
    args = parser.parse_args(['fleet', str(path)])
    path.write_text(json.dumps(dict(expected=['A'], snapshots=[snapshot(prompt='text-of-a-person')])))
    assert args.fn(args) == 3
    assert 'text-of-a-person' not in str(capsys.readouterr())
    path.write_text(json.dumps(dict(expected=['A'], snapshots=[])))
    assert args.fn(args) == 1
    assert json.loads(capsys.readouterr().out)['unknown'] == ['A']
