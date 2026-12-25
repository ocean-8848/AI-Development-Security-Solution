"""K02 Explicit local Skill manifests and MCP definitions, checked by K03 offline."""
import json
import os
import re
import stat
import tomllib
from pathlib import Path

from inspection_runtime.data_types import Report
from inspection_runtime.state_store import canonical, sha
from .other_tools import components


LIMIT = 1024 * 1024


def read_text(path):
    if not path.is_file() or path.is_symlink():
        raise ValueError('not a regular file')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError('not a regular file')
        data = stream.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError('component metadata too large')
    return data.decode('utf-8')


def record(client, kind, name, digest, report):
    return dict(client=client, kind=kind, name=name, source='local', version=digest,
                controls=sorted({c for f in report.findings for c in re.findall(r'\b[A-Z]{3}-[0-9]{2}\b', f.control)}),
                scan=report.verdict.name, rules=sorted({f.rule for f in report.findings}))


def unique_object(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError('duplicate JSON keys')
    return obj


def collect(skill_dirs, mcp_files):
    for spec in skill_dirs:
        client, directory = spec.split('=', 1)
        root = Path(directory)
        if not directory or root.is_symlink():
            raise ValueError('invalid skill root')
        for folder in sorted(root.iterdir()):
            if folder.is_symlink():
                raise ValueError('linked skill')
            manifest = folder / 'SKILL.md'
            if folder.is_dir() and (manifest.exists() or manifest.is_symlink()):
                text = read_text(manifest)
                report = components().scan_snippet(text, 'skill', 'SKILL.md', llm='off')
                yield record(client, 'skill', folder.name, sha(text), report)
    for spec in mcp_files:
        client, filename = spec.split('=', 1)
        path = Path(filename)
        text = read_text(path)
        if path.suffix.lower() == '.toml':
            servers = tomllib.loads(text).get('mcp_servers')
        else:
            data = json.loads(text, object_pairs_hook=unique_object)
            servers = data.get('mcpServers') if isinstance(data, dict) else None
        if not isinstance(servers, dict):
            raise ValueError('missing server map')
        for name, config in servers.items():
            if not isinstance(config, dict) or not any(isinstance(config.get(k), str) and config[k].strip()
                                                       for k in ('url', 'command')):
                raise ValueError('invalid MCP definition')
            if not isinstance(config.get('args', []), list) or any(
                    not isinstance(config.get(k, {}), dict) for k in ('env', 'headers', 'http_headers')):
                raise ValueError('invalid MCP parameters')
            findings = components().scan_mcp_servers({name: config}, 'mcp')
            digest = sha(canonical(config))
            yield record(client, 'mcp', name, digest, Report(name, 'mcp', digest, findings))
